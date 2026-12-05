#import "KPIOSurfaceIOFBProbeModule.h"
#import "KPSoftSymbols.h"
#import <UIKit/UIKit.h>
#import <IOSurface/IOSurfaceRef.h>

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
        _title = @"IOSurface & IOMFB State Audit";
        _subtitle = @"27.2 kext diff: IOSurface lock/map & IOMobileFramebufferUserClient";
        _icon = @"rectangle.3.group";
        _section = KPTestSectionKernelProbes;
    }
    return self;
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== KexProofV5 · IOSurface & IOMFB State Audit ===\n"];
    [report appendFormat:@"iOS %@ uid=%d\n", UIDevice.currentDevice.systemVersion, getuid()];

    [report appendString:@"\n--- Phase 1: IOSurface Allocation & Lock Telemetry ---\n"];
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
        uint32_t seed = 0;
        kern_return_t lk = IOSurfaceLock(surface, kIOSurfaceLockReadOnly, &seed);
        void *base = IOSurfaceGetBaseAddress(surface);
        kern_return_t ulk = IOSurfaceUnlock(surface, kIOSurfaceLockReadOnly, &seed);
        [report appendFormat:@"  IOSurfaceCreate OK id=%u allocSize=%zu lock=0x%x base=%p unlock=0x%x\n",
         sid, allocSize, lk, base, ulk];
        CFRelease(surface);
    } else {
        [report appendString:@"  IOSurfaceCreate FAILED\n"];
    }

    [report appendString:@"\n--- Phase 2: IOKit IOSurfaceRoot & IOMobileFramebuffer ---\n"];
    const KPIOKitAPI *io = KPGetIOKitAPI();
    if (!io->ready) {
        [report appendString:@"  IOKit unavailable\nVERDICT: IOKIT_UNAVAILABLE\n"];
        return report;
    }

    struct { const char *svc; uint32_t ucType; } targets[] = {
        { "IOSurfaceRoot", 0 },
        { "IOMobileFramebuffer", 0 },
        { "AppleH16ANEInterface", 0 },
        { "H11ANEIn", 0 }
    };
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
        CFMutableDictionaryRef match = io->matching(targets[i].svc);
        kp_io_service_t svc = match ? io->getMatchingService(0, match) : 0;
        if (!svc) {
            [report appendFormat:@"  %-24s service=NOT_FOUND\n", targets[i].svc];
            continue;
        }
        kp_io_connect_t conn = 0;
        kern_return_t kr = io->serviceOpen(svc, mach_task_self(), targets[i].ucType, &conn);
        [report appendFormat:@"  %-24s open_kr=0x%x conn=0x%x\n", targets[i].svc, kr, conn];
        if (kr == KERN_SUCCESS && conn != 0) {
            if (io->callMethod) {
                uint64_t outVals[4] = {0};
                uint32_t outCnt = 4;
                kern_return_t mkr = io->callMethod(conn, 0, NULL, 0, NULL, 0, outVals, &outCnt, NULL, NULL);
                [report appendFormat:@"    selector[0] probe -> kr=0x%x outCnt=%u\n", mkr, outCnt];
            }
            io->serviceClose(conn);
        }
        io->objectRelease(svc);
    }

    [report appendString:@"\nVERDICT: IOSURFACE_IOFB_AUDITED\n"];
    return report;
}

@end
