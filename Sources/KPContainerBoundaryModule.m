#import "KPContainerBoundaryModule.h"
#import "KPSoftSymbols.h"
#import <UIKit/UIKit.h>
#import <dirent.h>
#import <dlfcn.h>
#import <errno.h>
#import <fcntl.h>
#import <sys/stat.h>
#import <unistd.h>

@interface KPContainerBoundaryModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@end

@implementation KPContainerBoundaryModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"v5.container.boundary";
        _title = @"Container & AppGroup Boundary";
        _subtitle = @"AppGroup entitlement check, MobileContainerManager & path probes";
        _icon = @"folder.badge.questionmark";
        _section = KPTestSectionKernelProbes;
    }
    return self;
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== KexProofV5 · Container & AppGroup Boundary ===\n"];
    [report appendFormat:@"iOS %@ uid=%d home=%@\n",
     UIDevice.currentDevice.systemVersion, getuid(), NSHomeDirectory()];

    [report appendString:@"\n--- Phase 1: App Group Capability Check ---\n"];
    id groups = KPCopySelfEntitlementValue(@"com.apple.security.application-groups");
    id noContainer = KPCopySelfEntitlementValue(@"com.apple.private.security.no-container");
    [report appendFormat:@"  no-container entitlement: %@\n", noContainer ?: @"<absent/stripped>"];
    [report appendFormat:@"  application-groups entitlement: %@\n", groups ?: @"<absent>"];

    if ([groups isKindOfClass:NSArray.class] && [groups count] > 0) {
        for (id item in groups) {
            if ([item isKindOfClass:NSString.class]) {
                NSURL *u = [NSFileManager.defaultManager containerURLForSecurityApplicationGroupIdentifier:item];
                [report appendFormat:@"  group '%@' -> %@\n", item, u.path ?: @"nil"];
            }
        }
    } else {
        [report appendString:@"  NOTE: worse_query-style container traversal requires com.apple.security.application-groups.\n"];
        [report appendString:@"        Ad-hoc/unsigned IPA without AppGroup provisioning cannot allocate a shared group.\n"];
    }

    [report appendString:@"\n--- Phase 2: MobileContainerManager Framework Probe ---\n"];
    void *mcm = dlopen("/System/Library/PrivateFrameworks/MobileContainerManager.framework/MobileContainerManager", RTLD_LAZY);
    if (mcm) {
        [report appendFormat:@"  MobileContainerManager loaded=%p MCMContainer=%p MCMAppDataContainer=%p\n",
         mcm, (__bridge void *)NSClassFromString(@"MCMContainer"), (__bridge void *)NSClassFromString(@"MCMAppDataContainer")];
    } else {
        [report appendFormat:@"  MobileContainerManager dlopen failed: %s\n", dlerror() ?: "unknown"];
    }

    [report appendString:@"\n--- Phase 3: Cross-Container Filesystem Matrix ---\n"];
    NSArray<NSString *> *paths = @[
        @"/etc/hosts",
        @"/var/mobile/Library/Preferences/.GlobalPreferences.plist",
        @"/var/containers/Data/System",
        @"/var/containers/Shared/SystemGroup",
        @"/var/mobile/Containers/Data/Application",
        @"/var/mobile/Containers/Shared/AppGroup",
        @"/var/mobile/Containers/Data/PluginKitPlugin"
    ];
    int systemReadableCount = 0;
    int containerReadableCount = 0;
    for (NSUInteger idx = 0; idx < paths.count; idx++) {
        NSString *path = paths[idx];
        BOOL isContainerPath = (idx >= 2);
        struct stat st = {0};
        int sr = stat(path.fileSystemRepresentation, &st);
        int srErr = (sr == 0) ? 0 : errno;
        int fd = open(path.fileSystemRepresentation, O_RDONLY);
        int fdErr = (fd >= 0) ? 0 : errno;
        if (fd >= 0) {
            if (isContainerPath) {
                containerReadableCount++;
            } else {
                systemReadableCount++;
            }
            close(fd);
        }
        DIR *d = opendir(path.fileSystemRepresentation);
        int dirEntries = -1;
        if (d) {
            dirEntries = 0;
            while (readdir(d) != NULL && dirEntries < 64) dirEntries++;
            closedir(d);
            if (isContainerPath && dirEntries > 0) {
                containerReadableCount++;
            }
        }
        [report appendFormat:@"  %@ -> stat=%s(%d) open=%s(%d) readdir=%d\n",
         path,
         sr == 0 ? "OK" : strerror(srErr), srErr,
         fd >= 0 ? "OK" : strerror(fdErr), fdErr,
         dirEntries];
    }

    [report appendFormat:@"\nSummary: system_baseline_readable=%d container_paths_readable=%d\n",
     systemReadableCount, containerReadableCount];
    [report appendFormat:@"VERDICT: %@\n",
     (containerReadableCount > 0) ? @"CROSS_CONTAINER_VISIBLE" : @"CONTAINER_ISOLATED_BASELINE"];
    return report;
}

@end
