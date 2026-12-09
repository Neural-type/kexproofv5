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
                    [report appendFormat:@"  H1xANELoadBalancer props(%lu): [%@]\n",
                     (unsigned long)keys.count, [keys componentsJoinedByString:@","]];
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
                            for (uint32_t sel = 0; sel < 64 && hits.count < 24; sel++) {
                                uint64_t oSc[4] = {0}; uint32_t oScCnt = 4;
                                uint8_t oSt[256] = {0}; size_t oStSz = sizeof(oSt);
                                kern_return_t r0 = io->callMethod(conn, sel, NULL, 0, NULL, 0, oSc, &oScCnt, NULL, NULL);
                                if (r0 != (kern_return_t)0xe00002c2 && r0 != (kern_return_t)0xe00002c7) {
                                    [hits addObject:[NSString stringWithFormat:@"%u(0)=0x%x(oc=%u,v=0x%llx)", sel, (unsigned)r0, oScCnt, oScCnt ? oSc[0] : 0ULL]];
                                    continue;
                                }
                                uint64_t in1 = 0;
                                oScCnt = 4;
                                kern_return_t r1 = io->callMethod(conn, sel, &in1, 1, NULL, 0, oSc, &oScCnt, NULL, NULL);
                                if (r1 != (kern_return_t)0xe00002c2 && r1 != (kern_return_t)0xe00002c7) {
                                    [hits addObject:[NSString stringWithFormat:@"%u(1)=0x%x(oc=%u)", sel, (unsigned)r1, oScCnt]];
                                    continue;
                                }
                                uint8_t in64[64] = {0};
                                oStSz = sizeof(oSt);
                                kern_return_t rS = io->callMethod(conn, sel, NULL, 0, in64, sizeof(in64), NULL, NULL, oSt, &oStSz);
                                if (rS != (kern_return_t)0xe00002c2 && rS != (kern_return_t)0xe00002c7) {
                                    [hits addObject:[NSString stringWithFormat:@"%u(st64)=0x%x(ost=%zu)", sel, (unsigned)rS, oStSz]];
                                }
                            }
                            [report appendFormat:@"    H1xANE t=%u sels=[%@]\n", ucType, hits.count ? [hits componentsJoinedByString:@","] : @"none"];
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
