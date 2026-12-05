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
        const char *svcNames[] = { "H11ANEIn", "AppleH16ANEInterface", "AppleH11ANEInterface" };
        for (size_t i = 0; i < sizeof(svcNames) / sizeof(svcNames[0]); i++) {
            CFMutableDictionaryRef match = io->matching(svcNames[i]);
            kp_io_service_t svc = match ? io->getMatchingService(0, match) : 0;
            if (!svc) {
                [report appendFormat:@"  %-24s NOT_FOUND\n", svcNames[i]];
                continue;
            }
            for (uint32_t ucType = 0; ucType <= 2; ucType++) {
                kp_io_connect_t conn = 0;
                kern_return_t kr = io->serviceOpen(svc, mach_task_self(), ucType, &conn);
                [report appendFormat:@"  %-24s type=%u open_kr=0x%x conn=0x%x\n",
                 svcNames[i], ucType, kr, conn];
                if (kr == KERN_SUCCESS && conn != 0) io->serviceClose(conn);
            }
            io->objectRelease(svc);
        }
    }

    [report appendString:@"\nVERDICT: ANE_SURFACE_AUDITED\n"];
    return report;
}

@end
