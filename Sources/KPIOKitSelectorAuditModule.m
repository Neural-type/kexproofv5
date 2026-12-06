#import "KPIOKitSelectorAuditModule.h"
#import "KPLog.h"
#import "KPSoftSymbols.h"
#import <UIKit/UIKit.h>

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
                    if (qw[qi] != 0 && nz.count < 8) {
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

    [report appendString:@"\nVERDICT: IOKIT_SELECTORS_MAPPED\n"];
    return report;
}

@end
