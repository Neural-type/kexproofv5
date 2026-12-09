#import "KPANEInterfaceProbeModule.h"
#import "KPSoftSymbols.h"
#import <UIKit/UIKit.h>
#import <dlfcn.h>

@interface KPANEInterfaceProbeModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@end

@implementation KPANEInterfaceProbeModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"v5.ane.interface";
        _title = @"ANE Interface & ClientHints";
        _subtitle = @"27.2 kext diff: AppleH16ANEInterface & ANEClientHintsUserClient";
        _icon = @"brain.head.profile";
        _section = KPTestSectionKernelProbes;
    }
    return self;
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== KexProofV5 · ANE Interface Audit (ipsw-diffs 27.0->27.2) ===\n"];
    [report appendFormat:@"iOS %@ uid=%d\n", UIDevice.currentDevice.systemVersion, getuid()];

    void *aneFw = dlopen("/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine", RTLD_LAZY);
    void *espressoFw = dlopen("/System/Library/PrivateFrameworks/Espresso.framework/Espresso", RTLD_LAZY);
    [report appendFormat:@"  AppleNeuralEngine.framework: %@\n", aneFw ? @"LOADED" : @"UNAVAILABLE"];
    [report appendFormat:@"  Espresso.framework: %@\n", espressoFw ? @"LOADED" : @"UNAVAILABLE"];
    [report appendFormat:@"  _ANEClient class: %@\n", NSClassFromString(@"_ANEClient") ? @"PRESENT" : @"ABSENT"];
    [report appendFormat:@"  _ANEModel class: %@\n", NSClassFromString(@"_ANEModel") ? @"PRESENT" : @"ABSENT"];

    [report appendFormat:@"  sandbox_check iokit ANEClientHintsUserClient -> %d\n",
     KPSandboxCheckSoft("iokit-open-user-client", 4, "ANEClientHintsUserClient")];
    [report appendFormat:@"  sandbox_check iokit H11ANEInUserClient -> %d\n",
     KPSandboxCheckSoft("iokit-open-user-client", 4, "H11ANEInUserClient")];
    [report appendFormat:@"  sandbox_check mach-lookup com.apple.aned -> %d\n",
     KPSandboxCheckSoft("mach-lookup", 2, "com.apple.aned")];

    const KPIOKitAPI *io = KPGetIOKitAPI();
    if (io->ready) {
        const char *svcNames[] = { "H11ANEIn", "AppleH16ANEInterface", "AppleH11ANEInterface", "H1xANELoadBalancer" };
        for (size_t i = 0; i < sizeof(svcNames) / sizeof(svcNames[0]); i++) {
            CFMutableDictionaryRef match = io->matching(svcNames[i]);
            kp_io_service_t svc = match ? io->getMatchingService(0, match) : 0;
            if (!svc) {
                [report appendFormat:@"  %-24s NOT_FOUND\n", svcNames[i]];
                continue;
            }
            if (strcmp(svcNames[i], "H1xANELoadBalancer") == 0 && io->createCFProperties) {
                CFMutableDictionaryRef props = NULL;
                if (io->createCFProperties(svc, &props, kCFAllocatorDefault, 0) == KERN_SUCCESS && props) {
                    NSDictionary *d = CFBridgingRelease(props);
                    NSArray *keys = [d.allKeys sortedArrayUsingSelector:@selector(compare:)];
                    [report appendFormat:@"  H1xANELoadBalancer props(%lu): [%@] IOClass=%@\n",
                     (unsigned long)keys.count, [keys componentsJoinedByString:@","], d[@"IOClass"] ?: @"?"];
                }
                if (io->getParentIterator && io->iteratorNext) {
                    kp_io_object_t pit = 0;
                    NSMutableArray<NSString *> *parents = [NSMutableArray array];
                    if (io->getParentIterator(svc, "IOService", &pit) == KERN_SUCCESS && pit) {
                        kp_io_object_t pObj = 0;
                        while ((pObj = io->iteratorNext(pit)) != 0 && parents.count < 8) {
                            NSString *pc = KPCopyIOObjectClassName(io, pObj);
                            if (pc) [parents addObject:pc];
                            io->objectRelease(pObj);
                        }
                        io->objectRelease(pit);
                    }
                    [report appendFormat:@"  H1xANELoadBalancer parents=[%@]\n", parents.count ? [parents componentsJoinedByString:@","] : @"none"];
                }
                if (io->getChildIterator && io->iteratorNext) {
                    kp_io_object_t cit = 0;
                    NSMutableArray<NSString *> *children = [NSMutableArray array];
                    if (io->getChildIterator(svc, "IOService", &cit) == KERN_SUCCESS && cit) {
                        kp_io_object_t cObj = 0;
                        while ((cObj = io->iteratorNext(cit)) != 0 && children.count < 16) {
                            NSString *cc = KPCopyIOObjectClassName(io, cObj);
                            if (cc) [children addObject:cc];
                            io->objectRelease(cObj);
                        }
                        io->objectRelease(cit);
                    }
                    [report appendFormat:@"  H1xANELoadBalancer children=[%@]\n", children.count ? [children componentsJoinedByString:@","] : @"none"];
                }
            }
            uint32_t maxUc = (strcmp(svcNames[i], "H1xANELoadBalancer") == 0) ? 5 : 2;
            for (uint32_t ucType = 0; ucType <= maxUc; ucType++) {
                kp_io_connect_t conn = 0;
                kern_return_t kr = io->serviceOpen(svc, mach_task_self(), ucType, &conn);
                [report appendFormat:@"  %-24s type=%u open_kr=0x%x conn=0x%x\n",
                 svcNames[i], ucType, kr, conn];
                if (kr == KERN_SUCCESS && conn != 0) {
                    if (strcmp(svcNames[i], "H1xANELoadBalancer") == 0) {
                        if (io->mapMemory && io->unmapMemory) {
                            NSMutableArray<NSString *> *maps = [NSMutableArray array];
                            for (uint32_t mt = 0; mt <= 4; mt++) {
                                mach_vm_address_t ma = 0;
                                mach_vm_size_t msz = 0;
                                kern_return_t mkr = io->mapMemory(conn, mt, mach_task_self(), &ma, &msz, 1);
                                if (mkr != (kern_return_t)0xe00002c2 && mkr != (kern_return_t)0xe00002c7) {
                                    [maps addObject:[NSString stringWithFormat:@"t%u=0x%x(sz=0x%llx)", mt, (unsigned)mkr, (unsigned long long)msz]];
                                }
                                if (mkr == KERN_SUCCESS && ma) {
                                    io->unmapMemory(conn, mt, mach_task_self(), ma);
                                }
                            }
                            [report appendFormat:@"    H1xANE t=%u map=[%@]\n", ucType, maps.count ? [maps componentsJoinedByString:@","] : @"none"];
                        }
                        if (io->callMethod) {
                            NSMutableArray<NSString *> *hits = [NSMutableArray array];
                            const size_t stSizes[] = { 4, 8, 16, 32, 64, 128, 256, 512 };
                            for (uint32_t sel = 0; sel < 128 && hits.count < 32; sel++) {
                                BOOL hit = NO;
                                for (uint32_t nSc = 0; nSc <= 4 && !hit; nSc++) {
                                    uint64_t inSc[4] = {0};
                                    uint64_t oSc[16] = {0}; uint32_t oScCnt = 16;
                                    kern_return_t r = io->callMethod(conn, sel, nSc ? inSc : NULL, nSc, NULL, 0, oSc, &oScCnt, NULL, NULL);
                                    if (r != (kern_return_t)0xe00002c2 && r != (kern_return_t)0xe00002c7) {
                                        [hits addObject:[NSString stringWithFormat:@"%u(sc%u)=0x%x(oc=%u,v=0x%llx)", sel, nSc, (unsigned)r, oScCnt, oScCnt ? oSc[0] : 0ULL]];
                                        hit = YES;
                                    }
                                }
                                for (size_t si = 0; si < sizeof(stSizes) / sizeof(stSizes[0]) && !hit; si++) {
                                    uint8_t inSt[512] = {0};
                                    uint8_t oSt[4096] = {0}; size_t oStSz = sizeof(oSt);
                                    kern_return_t rs = io->callMethod(conn, sel, NULL, 0, inSt, stSizes[si], NULL, NULL, oSt, &oStSz);
                                    if (rs != (kern_return_t)0xe00002c2 && rs != (kern_return_t)0xe00002c7) {
                                        [hits addObject:[NSString stringWithFormat:@"%u(st%zu)=0x%x(ost=%zu)", sel, stSizes[si], (unsigned)rs, oStSz]];
                                        hit = YES;
                                    }
                                }
                                if (!hit && sel < 32) {
                                    const size_t mixSt[] = { 8, 16, 32, 64, 128 };
                                    for (uint32_t msc = 1; msc <= 2 && !hit; msc++) {
                                        uint64_t mSc[2] = {0};
                                        for (size_t mi = 0; mi < sizeof(mixSt) / sizeof(mixSt[0]) && !hit; mi++) {
                                            uint8_t inSt[128] = {0};
                                            uint8_t oSt[512] = {0}; size_t oStSz = sizeof(oSt);
                                            uint64_t oSc[8] = {0}; uint32_t oScCnt = 8;
                                            kern_return_t rm = io->callMethod(conn, sel, mSc, msc, inSt, mixSt[mi], oSc, &oScCnt, oSt, &oStSz);
                                            if (rm != (kern_return_t)0xe00002c2 && rm != (kern_return_t)0xe00002c7) {
                                                [hits addObject:[NSString stringWithFormat:@"%u(%usc+st%zu)=0x%x", sel, msc, mixSt[mi], (unsigned)rm]];
                                                hit = YES;
                                            }
                                        }
                                    }
                                }
                            }
                            [report appendFormat:@"    H1xANE t=%u sels=[%@]\n", ucType, hits.count ? [hits componentsJoinedByString:@","] : @"none"];
                        }
                        if (io->connectTrap0) {
                            NSMutableArray<NSString *> *traps = [NSMutableArray array];
                            for (uint32_t ti = 0; ti <= 6; ti++) {
                                kern_return_t tkr = io->connectTrap0(conn, ti);
                                if (tkr != (kern_return_t)0xe00002c7 && tkr != (kern_return_t)0xe00002c2) {
                                    [traps addObject:[NSString stringWithFormat:@"t%u=0x%x", ti, (unsigned)tkr]];
                                }
                            }
                            [report appendFormat:@"    H1xANE t=%u traps=[%@]\n", ucType, traps.count ? [traps componentsJoinedByString:@","] : @"none"];
                        }
                        if (io->setNotificationPort) {
                            mach_port_t nPort = MACH_PORT_NULL;
                            NSMutableArray<NSString *> *nHits = [NSMutableArray array];
                            if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &nPort) == KERN_SUCCESS && nPort) {
                                for (uint32_t nt = 0; nt <= 3; nt++) {
                                    kern_return_t nkr = io->setNotificationPort(conn, nt, nPort, 0x1234);
                                    if (nkr != (kern_return_t)0xe00002c7 && nkr != (kern_return_t)0xe00002c2) {
                                        [nHits addObject:[NSString stringWithFormat:@"n%u=0x%x", nt, (unsigned)nkr]];
                                    }
                                }
                                mach_port_mod_refs(mach_task_self(), nPort, MACH_PORT_RIGHT_RECEIVE, -1);
                            }
                            [report appendFormat:@"    H1xANE t=%u nport=[%@]\n", ucType, nHits.count ? [nHits componentsJoinedByString:@","] : @"none"];
                        }
                    }
                    io->serviceClose(conn);
                }
            }
            io->objectRelease(svc);
        }
    }

    [report appendString:@"\nVERDICT: ANE_SURFACE_AUDITED\n"];
    return report;
}

@end
