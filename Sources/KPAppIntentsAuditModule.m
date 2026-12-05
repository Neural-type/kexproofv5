#import "KPAppIntentsAuditModule.h"
#import "KPSoftSymbols.h"
#import <UIKit/UIKit.h>
#import <dlfcn.h>

@interface KPAppIntentsAuditModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@end

@implementation KPAppIntentsAuditModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"v5.intents.audit";
        _title = @"AppIntents & LinkServices Audit";
        _subtitle = @"CVE-2026-112692 / 113963 framework classes & serialization checks";
        _icon = @"link.circle";
        _section = KPTestSectionKernelProbes;
    }
    return self;
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== KexProofV5 · AppIntents & LinkServices Audit ===\n"];
    [report appendFormat:@"iOS %@ uid=%d\n", UIDevice.currentDevice.systemVersion, getuid()];

    void *intentsH = dlopen("/System/Library/Frameworks/Intents.framework/Intents", RTLD_LAZY);
    void *linkH = dlopen("/System/Library/PrivateFrameworks/LinkServices.framework/LinkServices", RTLD_LAZY);
    void *appIntentsH = dlopen("/System/Library/Frameworks/AppIntents.framework/AppIntents", RTLD_LAZY);

    [report appendFormat:@"\n--- Phase 1: Framework Handles ---\n"];
    [report appendFormat:@"  Intents.framework: %@\n", intentsH ? @"LOADED" : @"FAILED"];
    [report appendFormat:@"  LinkServices.framework: %@\n", linkH ? @"LOADED" : @"FAILED"];
    [report appendFormat:@"  AppIntents.framework: %@\n", appIntentsH ? @"LOADED" : @"FAILED"];

    [report appendFormat:@"\n--- Phase 2: Target Classes & Selectors ---\n"];
    Class inFileCls = NSClassFromString(@"INFile");
    Class lnEndpointCls = NSClassFromString(@"LNConnectionListenerEndpoint");
    Class lnExecCls = NSClassFromString(@"LNActionExecutor");
    Class lnConnCls = NSClassFromString(@"LNConnection");

    [report appendFormat:@"  INFile: %@\n", inFileCls ? @"PRESENT" : @"MISSING"];
    [report appendFormat:@"  LNConnectionListenerEndpoint: %@\n", lnEndpointCls ? @"PRESENT" : @"MISSING"];
    [report appendFormat:@"  LNActionExecutor: %@\n", lnExecCls ? @"PRESENT" : @"MISSING"];
    [report appendFormat:@"  LNConnection: %@\n", lnConnCls ? @"PRESENT" : @"MISSING"];

    if (lnExecCls) {
        BOOL hasPerform = [lnExecCls instancesRespondToSelector:NSSelectorFromString(@"performWithoutValidation")];
        [report appendFormat:@"  -[LNActionExecutor performWithoutValidation]: %@\n", hasPerform ? @"YES" : @"NO"];
    }
    if (lnEndpointCls) {
        BOOL hasInit = [lnEndpointCls instancesRespondToSelector:
                        NSSelectorFromString(@"initWithProcessInstanceIdentifier:bundleIdentifier:xpcListenerEndpoint:auditToken:")];
        [report appendFormat:@"  -[LNConnectionListenerEndpoint initWithProcessInstanceIdentifier:...]: %@\n", hasInit ? @"YES" : @"NO"];
    }

    [report appendFormat:@"\n--- Phase 3: INFile Benign Serialization Check ---\n"];
    if (inFileCls) {
        NSURL *tmpURL = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:@"kp5_probe.txt"]];
        [@"probe" writeToURL:tmpURL atomically:YES encoding:NSUTF8StringEncoding error:nil];
        SEL sel = NSSelectorFromString(@"fileWithFileURL:filename:typeIdentifier:");
        if ([inFileCls respondsToSelector:sel]) {
            id (*msgSend)(id, SEL, NSURL *, NSString *, NSString *) =
                (id (*)(id, SEL, NSURL *, NSString *, NSString *))[inFileCls methodForSelector:sel];
            id obj = msgSend(inFileCls, sel, tmpURL, @"kp5_probe.txt", @"public.plain-text");
            NSError *err = nil;
            NSData *data = obj ? [NSKeyedArchiver archivedDataWithRootObject:obj requiringSecureCoding:YES error:&err] : nil;
            [report appendFormat:@"  INFile created=%@ archivedBytes=%lu err=%@\n",
             obj ? @"YES" : @"NO",
             (unsigned long)data.length,
             err ? err.localizedDescription : @"none"];
        } else {
            [report appendString:@"  fileWithFileURL:filename:typeIdentifier: unavailable\n"];
        }
        [[NSFileManager defaultManager] removeItemAtURL:tmpURL error:nil];
    }

    [report appendFormat:@"\n  sandbox_check mach-lookup com.apple.linkd.registry -> %d\n",
     KPSandboxCheckSoft("mach-lookup", 2, "com.apple.linkd.registry")];
    [report appendString:@"\nVERDICT: INTENTS_SURFACE_AUDITED\n"];
    return report;
}

@end
