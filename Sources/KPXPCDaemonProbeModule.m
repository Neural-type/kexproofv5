#import "KPXPCDaemonProbeModule.h"
#import "KPSoftSymbols.h"
#import <UIKit/UIKit.h>
#import <dlfcn.h>

#if __has_include(<xpc/xpc.h>)
#import <xpc/xpc.h>
#define KP_HAS_XPC 1
#else
#define KP_HAS_XPC 0
typedef void *xpc_object_t;
typedef void *xpc_type_t;
typedef xpc_object_t xpc_connection_t;
#endif

typedef xpc_connection_t (*KPXPCConnCreateFn)(const char *name, dispatch_queue_t targetq, uint64_t flags);
typedef void (*KPXPCConnSetHandlerFn)(xpc_connection_t conn, void (^handler)(xpc_object_t event));
typedef void (*KPXPCConnResumeFn)(xpc_connection_t conn);
typedef void (*KPXPCConnCancelFn)(xpc_connection_t conn);
typedef void (*KPXPCSendWithReplyFn)(xpc_connection_t conn, xpc_object_t msg, dispatch_queue_t q, void (^handler)(xpc_object_t reply));
typedef xpc_object_t (*KPXPCDictCreateFn)(const char *const *keys, const void *values, size_t count);
typedef void (*KPXPCDictSetStringFn)(xpc_object_t dict, const char *key, const char *val);
typedef void (*KPXPCDictSetInt64Fn)(xpc_object_t dict, const char *key, int64_t val);
typedef xpc_type_t (*KPXPCGetTypeFn)(xpc_object_t obj);
typedef const char *(*KPXPCTypeGetNameFn)(xpc_type_t type);
typedef char *(*KPXPCCopyDescFn)(xpc_object_t obj);

typedef struct {
    BOOL ready;
    KPXPCConnCreateFn create;
    KPXPCConnSetHandlerFn setHandler;
    KPXPCConnResumeFn resume;
    KPXPCConnCancelFn cancel;
    KPXPCSendWithReplyFn sendWithReply;
    KPXPCDictCreateFn dictCreate;
    KPXPCDictSetStringFn dictSetString;
    KPXPCDictSetInt64Fn dictSetInt64;
    KPXPCGetTypeFn getType;
    KPXPCTypeGetNameFn typeName;
    KPXPCCopyDescFn copyDesc;
} KPXPCAPI;

static const KPXPCAPI *KPGetXPCAPI(void) {
    static KPXPCAPI api;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        api.create = (KPXPCConnCreateFn)dlsym(RTLD_DEFAULT, "xpc_connection_create_mach_service");
        api.setHandler = (KPXPCConnSetHandlerFn)dlsym(RTLD_DEFAULT, "xpc_connection_set_event_handler");
        api.resume = (KPXPCConnResumeFn)dlsym(RTLD_DEFAULT, "xpc_connection_resume");
        api.cancel = (KPXPCConnCancelFn)dlsym(RTLD_DEFAULT, "xpc_connection_cancel");
        api.sendWithReply = (KPXPCSendWithReplyFn)dlsym(RTLD_DEFAULT, "xpc_connection_send_message_with_reply");
        api.dictCreate = (KPXPCDictCreateFn)dlsym(RTLD_DEFAULT, "xpc_dictionary_create");
        api.dictSetString = (KPXPCDictSetStringFn)dlsym(RTLD_DEFAULT, "xpc_dictionary_set_string");
        api.dictSetInt64 = (KPXPCDictSetInt64Fn)dlsym(RTLD_DEFAULT, "xpc_dictionary_set_int64");
        api.getType = (KPXPCGetTypeFn)dlsym(RTLD_DEFAULT, "xpc_get_type");
        api.typeName = (KPXPCTypeGetNameFn)dlsym(RTLD_DEFAULT, "xpc_type_get_name");
        api.copyDesc = (KPXPCCopyDescFn)dlsym(RTLD_DEFAULT, "xpc_copy_description");
        api.ready = (api.create && api.setHandler && api.resume && api.cancel &&
                     api.sendWithReply && api.dictCreate && api.getType && api.typeName);
    });
    return &api;
}

@interface KPXPCDaemonProbeModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@end

@implementation KPXPCDaemonProbeModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"v5.xpc.daemons";
        _title = @"XPC Daemon Reachability";
        _subtitle = @"27.2/27.2.1 diff Mach services + sb=0 full reply & schema checks";
        _icon = @"antenna.radiowaves.left.and.right";
        _section = KPTestSectionKernelProbes;
    }
    return self;
}

- (NSString *)sendDict:(xpc_object_t)msg toService:(const char *)name timeoutMs:(int64_t)timeoutMs api:(const KPXPCAPI *)xpc {
    xpc_connection_t conn = xpc->create(name, NULL, 0);
    if (!conn) return @"conn=NULL";

    __block NSString *replySummary = @"TIMEOUT";
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    xpc->setHandler(conn, ^(xpc_object_t event) {
        (void)event;
    });
    xpc->resume(conn);

    dispatch_queue_t rq = dispatch_queue_create("com.stealth.kexproofv5.xpc", DISPATCH_QUEUE_SERIAL);
    xpc->sendWithReply(conn, msg, rq, ^(xpc_object_t reply) {
        if (!reply) {
            replySummary = @"NULL_REPLY";
        } else {
            xpc_type_t t = xpc->getType(reply);
            const char *tname = t ? xpc->typeName(t) : "unknown";
            char *desc = xpc->copyDesc ? xpc->copyDesc(reply) : NULL;
            NSString *dstr = desc ? [NSString stringWithUTF8String:desc] : @"";
            if (desc) free(desc);
            dstr = [[dstr stringByReplacingOccurrencesOfString:@"\n" withString:@" "]
                    stringByReplacingOccurrencesOfString:@"\t" withString:@" "];
            while ([dstr containsString:@"  "]) {
                dstr = [dstr stringByReplacingOccurrencesOfString:@"  " withString:@" "];
            }
            dstr = [dstr stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
            if (dstr.length > 260) {
                dstr = [[dstr substringToIndex:260] stringByAppendingString:@"..."];
            }
            replySummary = [NSString stringWithFormat:@"type=%s %@", tname ?: "?", dstr];
        }
        dispatch_semaphore_signal(sem);
    });

    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, timeoutMs * NSEC_PER_MSEC));
    xpc->cancel(conn);
    return replySummary;
}

- (NSString *)probeService:(const char *)name note:(const char *)note api:(const KPXPCAPI *)xpc {
    int sb = KPSandboxCheckSoft("mach-lookup", 2, name);
    xpc_object_t ping = xpc->dictCreate(NULL, NULL, 0);
    if (xpc->dictSetString) {
        xpc->dictSetString(ping, "kp_probe", "status");
    }
    NSString *reply = [self sendDict:ping toService:name timeoutMs:1200 api:xpc];
    return [NSString stringWithFormat:@"  %-48s sb=%d %@ (%s)\n", name, sb, reply, note];
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== KexProofV5 · XPC Daemon Reachability (ipsw-diffs 27.0->27.2.1) ===\n"];
    [report appendFormat:@"iOS %@ uid=%d\n\n", UIDevice.currentDevice.systemVersion, getuid()];

    const KPXPCAPI *xpc = KPGetXPCAPI();
    if (!xpc->ready) {
        [report appendString:@"XPC symbols unavailable\nVERDICT: XPC_UNAVAILABLE\n"];
        return report;
    }

    [report appendString:@"--- Phase 1: Service Matrix (260-char full reply) ---\n"];
    struct { const char *name; const char *note; } services[] = {
        { "com.apple.revisiond", "Storage CVE-2026-112487 / revisiond.md" },
        { "com.apple.containermanagerd", "Container manager" },
        { "com.apple.linkd.registry", "AppIntents CVE-2026-112692 / 113963" },
        { "com.apple.linkd.extension", "AppIntents extension" },
        { "com.apple.coremedia.mediaplaybackd.bytestream.xpc", "CoreMedia ByteStream" },
        { "com.apple.aned", "Apple Neural Engine daemon" },
        { "com.apple.mobileassetd", "MobileAsset (27.2.1 updated)" },
        { "com.apple.fileproviderd", "FileProvider CVE-2026-113896" },
        { "com.apple.mediaanalysisd", "MediaAnalysis CVE-2026-113915" },
        { "com.apple.lsd.mapdb", "LaunchServices mapdb" },
        { "com.apple.securityd", "Security daemon" }
    };
    size_t count = sizeof(services) / sizeof(services[0]);
    for (size_t i = 0; i < count; i++) {
        [report appendString:[self probeService:services[i].name note:services[i].note api:xpc]];
    }

    [report appendString:@"\n--- Phase 2: sb=0 Schema Handshake Probes ---\n"];
    if (xpc->dictSetString && xpc->dictSetInt64) {
        xpc_object_t rev1 = xpc->dictCreate(NULL, NULL, 0);
        xpc->dictSetString(rev1, "command", "status");
        [report appendFormat:@"  revisiond [command=status] -> %@\n",
         [self sendDict:rev1 toService:"com.apple.revisiond" timeoutMs:1200 api:xpc]];

        xpc_object_t rev2 = xpc->dictCreate(NULL, NULL, 0);
        xpc->dictSetInt64(rev2, "GSMessageType", 0);
        [report appendFormat:@"  revisiond [GSMessageType=0] -> %@\n",
         [self sendDict:rev2 toService:"com.apple.revisiond" timeoutMs:1200 api:xpc]];

        xpc_object_t mcm1 = xpc->dictCreate(NULL, NULL, 0);
        xpc->dictSetInt64(mcm1, "Command", 0);
        [report appendFormat:@"  containermanagerd [Command=0] -> %@\n",
         [self sendDict:mcm1 toService:"com.apple.containermanagerd" timeoutMs:1200 api:xpc]];

        xpc_object_t cm1 = xpc->dictCreate(NULL, NULL, 0);
        xpc->dictSetString(cm1, "op", "ping");
        [report appendFormat:@"  mediaplaybackd [op=ping] -> %@\n",
         [self sendDict:cm1 toService:"com.apple.coremedia.mediaplaybackd.bytestream.xpc" timeoutMs:1200 api:xpc]];
    }

    [report appendString:@"\nVERDICT: XPC_MATRIX_COMPLETE\n"];
    return report;
}

@end
