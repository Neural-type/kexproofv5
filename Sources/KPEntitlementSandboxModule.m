#import "KPEntitlementSandboxModule.h"
#import "KPSoftSymbols.h"
#import <UIKit/UIKit.h>
#import <dlfcn.h>

@interface KPEntitlementSandboxModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@end

@implementation KPEntitlementSandboxModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"v5.sandbox.surface";
        _title = @"Sandbox & IOKit Surface";
        _subtitle = @"Runtime entitlements, sandbox_check and 27.2-diff IOKit UserClients";
        _icon = @"lock.shield";
        _section = KPTestSectionKernelProbes;
    }
    return self;
}

static NSString *KPSBVerdict(int rc) {
    if (rc == 0) return @"ALLOWED(0)";
    if (rc == 1) return @"DENIED(1)";
    if (rc == -2) return @"SYMBOL_MISSING";
    return [NSString stringWithFormat:@"ERR(%d)", rc];
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== KexProofV5 · Sandbox & IOKit Surface ===\n"];
    [report appendFormat:@"iOS %@ uid=%d euid=%d pid=%d\n",
     UIDevice.currentDevice.systemVersion, getuid(), geteuid(), getpid()];

    [report appendString:@"\n--- Phase 1: Runtime SecTask Entitlements ---\n"];
    NSArray<NSString *> *entKeys = @[
        @"platform-application",
        @"com.apple.private.security.no-container",
        @"com.apple.private.security.container-required",
        @"com.apple.security.application-groups",
        @"com.apple.developer.kernel.increased-memory-limit",
        @"get-task-allow",
        @"application-identifier",
        @"com.apple.developer.team-identifier",
        @"com.apple.private.amfi.can-load-cdhash",
        @"com.apple.private.ane.allow-set-client-hints"
    ];
    for (NSString *key in entKeys) {
        id val = KPCopySelfEntitlementValue(key);
        if (val) {
            NSString *desc = [[val description] stringByReplacingOccurrencesOfString:@"\n" withString:@" "];
            [report appendFormat:@"  %@ = %@\n", key, desc];
        } else {
            [report appendFormat:@"  %@ = <absent/stripped>\n", key];
        }
    }

    [report appendString:@"\n--- Phase 2: sandbox_check() Policy Matrix ---\n"];
    [report appendString:@"  Note: IOServiceOpen() is authoritative; sandbox_check(ftype=4) may disagree.\n"];
    struct { const char *op; int ftype; const char *arg; } sbChecks[] = {
        { "file-read-data", 1, "/private/var/mobile/Library/Preferences/.GlobalPreferences.plist" },
        { "file-read-data", 1, "/var/containers/Data/System" },
        { "file-read-data", 1, "/var/mobile/Containers/Data/Application" },
        { "file-read-data", 1, "/etc/hosts" },
        { "mach-lookup", 2, "com.apple.revisiond" },
        { "mach-lookup", 2, "com.apple.containermanagerd" },
        { "mach-lookup", 2, "com.apple.linkd.registry" },
        { "mach-lookup", 2, "com.apple.aned" },
        { "mach-lookup", 2, "com.apple.coremedia.mediaplaybackd.bytestream.xpc" },
        { "iokit-open-user-client", 4, "IOSurfaceRootUserClient" },
        { "iokit-open-user-client", 4, "IOMobileFramebufferUserClient" },
        { "iokit-open-user-client", 4, "IOHIDEventServiceFastPathUserClient" },
        { "iokit-open-user-client", 4, "H11ANEInUserClient" },
        { "iokit-open-user-client", 4, "AppleMobileFileIntegrityUserClient" }
    };
    size_t sbCount = sizeof(sbChecks) / sizeof(sbChecks[0]);
    for (size_t i = 0; i < sbCount; i++) {
        int rc = KPSandboxCheckSoft(sbChecks[i].op, sbChecks[i].ftype, sbChecks[i].arg);
        [report appendFormat:@"  %s [%s] -> %@\n", sbChecks[i].op, sbChecks[i].arg, KPSBVerdict(rc)];
    }

    [report appendString:@"\n--- Phase 3: IOKit Service Match & Open (ipsw-diffs 27.0->27.2) ---\n"];
    const KPIOKitAPI *io = KPGetIOKitAPI();
    if (!io->ready) {
        [report appendString:@"IOKit framework unavailable\n"];
        [report appendString:@"\nVERDICT: IOKIT_UNAVAILABLE\n"];
        return report;
    }

    struct { const char *svc; uint32_t maxType; const char *note; } ioTargets[] = {
        { "IOSurfaceRoot", 4, "container-open (27.2 2-fn diff CVE-2026-112477)" },
        { "IOMobileFramebuffer", 4, "container-open (27.2 stop/start diff CVE-2026-112459)" },
        { "IOGPU", 16, "AGX/GPU ucType sweep" },
        { "AGXAccelerator", 16, "AGX family ucType sweep" },
        { "IOHIDEventService", 16, "HID ucType sweep (TCC-gated in 27.2)" },
        { "AppleSPUHIDDevice", 4, "SPU HID" },
        { "H11ANEIn", 16, "ANE user client ucType sweep" },
        { "AppleH16ANEInterface", 0, "ANE interface class name" },
        { "AppleAVE2Driver", 8, "AVE2 direct IOKit ucType sweep" },
        { "AppleM2ScalerCSCDriver", 4, "M2 scaler" },
        { "AppleJPEGDriver", 4, "JPEG driver" },
        { "AppleMobileFileIntegrity", 0, "entitlement-gated control" },
        { "IOPMrootDomain", 0, "signed-app gated in 27.x" }
    };
    int openCount = 0;
    size_t ioCount = sizeof(ioTargets) / sizeof(ioTargets[0]);
    for (size_t i = 0; i < ioCount; i++) {
        CFMutableDictionaryRef match = io->matching(ioTargets[i].svc);
        if (!match) {
            [report appendFormat:@"  %-26s match=NULL\n", ioTargets[i].svc];
            continue;
        }
        kp_io_service_t svc = io->getMatchingService(0, match);
        if (!svc) {
            [report appendFormat:@"  %-26s NOT_FOUND (%s)\n", ioTargets[i].svc, ioTargets[i].note];
            continue;
        }
        NSString *ucClass = nil;
        if (io->createCFProperty) {
            CFTypeRef prop = io->createCFProperty(svc, CFSTR("IOUserClientClass"), kCFAllocatorDefault, 0);
            if (prop) {
                if (CFGetTypeID(prop) == CFStringGetTypeID()) {
                    ucClass = [(__bridge NSString *)prop copy];
                }
                CFRelease(prop);
            }
        }
        kern_return_t baseKr = KERN_FAILURE;
        NSMutableArray<NSString *> *openTypes = [NSMutableArray array];
        NSMutableArray<NSString *> *altErrors = [NSMutableArray array];
        for (uint32_t t = 0; t <= ioTargets[i].maxType; t++) {
            kp_io_connect_t conn = 0;
            kern_return_t kr = io->serviceOpen(svc, mach_task_self(), t, &conn);
            if (t == 0) baseKr = kr;
            if (kr == KERN_SUCCESS && conn != 0) {
                openCount++;
                [openTypes addObject:[NSString stringWithFormat:@"t=%u(0x%x)", t, conn]];
                io->serviceClose(conn);
            } else if (t > 0 && kr != baseKr) {
                [altErrors addObject:[NSString stringWithFormat:@"t=%u:0x%x", t, kr]];
            }
        }
        NSString *ucSuffix = ucClass ? [NSString stringWithFormat:@" uc=%@", ucClass] : @"";
        if (openTypes.count > 0) {
            [report appendFormat:@"  %-26s OPEN_OK [%@]%@ (%s)\n",
             ioTargets[i].svc, [openTypes componentsJoinedByString:@","], ucSuffix, ioTargets[i].note];
        } else {
            NSString *alt = altErrors.count ? [NSString stringWithFormat:@" alt=[%@]", [altErrors componentsJoinedByString:@","]] : @"";
            [report appendFormat:@"  %-26s MATCH_ONLY base_kr=0x%x%@%@ (%s)\n",
             ioTargets[i].svc, baseKr, alt, ucSuffix, ioTargets[i].note];
        }
        io->objectRelease(svc);
    }

    [report appendFormat:@"\nSummary: open_iokit_clients=%d\n", openCount];
    [report appendString:@"VERDICT: SURFACE_AUDITED\n"];
    return report;
}

@end
