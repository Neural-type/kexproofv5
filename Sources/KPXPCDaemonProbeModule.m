#import "KPXPCDaemonProbeModule.h"
#import "KPLog.h"
#import "KPSoftSymbols.h"
#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <unistd.h>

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
typedef xpc_connection_t (*KPXPCConnCreateFromEndpointFn)(xpc_object_t endpoint);
typedef void (*KPXPCConnSetHandlerFn)(xpc_connection_t conn, void (^handler)(xpc_object_t event));
typedef void (*KPXPCConnResumeFn)(xpc_connection_t conn);
typedef void (*KPXPCConnCancelFn)(xpc_connection_t conn);
typedef void (*KPXPCSendWithReplyFn)(xpc_connection_t conn, xpc_object_t msg, dispatch_queue_t q, void (^handler)(xpc_object_t reply));
typedef xpc_object_t (*KPXPCDictCreateFn)(const char *const *keys, const void *values, size_t count);
typedef void (*KPXPCDictSetStringFn)(xpc_object_t dict, const char *key, const char *val);
typedef void (*KPXPCDictSetInt64Fn)(xpc_object_t dict, const char *key, int64_t val);
typedef xpc_object_t (*KPXPCDictGetValueFn)(xpc_object_t dict, const char *key);
typedef int64_t (*KPXPCDictGetInt64Fn)(xpc_object_t dict, const char *key);
typedef xpc_type_t (*KPXPCGetTypeFn)(xpc_object_t obj);
typedef const char *(*KPXPCTypeGetNameFn)(xpc_type_t type);
typedef char *(*KPXPCCopyDescFn)(xpc_object_t obj);

typedef struct {
    BOOL ready;
    KPXPCConnCreateFn create;
    KPXPCConnCreateFromEndpointFn createFromEndpoint;
    KPXPCConnSetHandlerFn setHandler;
    KPXPCConnResumeFn resume;
    KPXPCConnCancelFn cancel;
    KPXPCSendWithReplyFn sendWithReply;
    KPXPCDictCreateFn dictCreate;
    KPXPCDictSetStringFn dictSetString;
    KPXPCDictSetInt64Fn dictSetInt64;
    KPXPCDictGetValueFn dictGetValue;
    KPXPCDictGetInt64Fn dictGetInt64;
    KPXPCGetTypeFn getType;
    KPXPCTypeGetNameFn typeName;
    KPXPCCopyDescFn copyDesc;
} KPXPCAPI;

static const KPXPCAPI *KPGetXPCAPI(void) {
    static KPXPCAPI api;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        api.create = (KPXPCConnCreateFn)dlsym(RTLD_DEFAULT, "xpc_connection_create_mach_service");
        api.createFromEndpoint = (KPXPCConnCreateFromEndpointFn)dlsym(RTLD_DEFAULT, "xpc_connection_create_from_endpoint");
        api.setHandler = (KPXPCConnSetHandlerFn)dlsym(RTLD_DEFAULT, "xpc_connection_set_event_handler");
        api.resume = (KPXPCConnResumeFn)dlsym(RTLD_DEFAULT, "xpc_connection_resume");
        api.cancel = (KPXPCConnCancelFn)dlsym(RTLD_DEFAULT, "xpc_connection_cancel");
        api.sendWithReply = (KPXPCSendWithReplyFn)dlsym(RTLD_DEFAULT, "xpc_connection_send_message_with_reply");
        api.dictCreate = (KPXPCDictCreateFn)dlsym(RTLD_DEFAULT, "xpc_dictionary_create");
        api.dictSetString = (KPXPCDictSetStringFn)dlsym(RTLD_DEFAULT, "xpc_dictionary_set_string");
        api.dictSetInt64 = (KPXPCDictSetInt64Fn)dlsym(RTLD_DEFAULT, "xpc_dictionary_set_int64");
        api.dictGetValue = (KPXPCDictGetValueFn)dlsym(RTLD_DEFAULT, "xpc_dictionary_get_value");
        api.dictGetInt64 = (KPXPCDictGetInt64Fn)dlsym(RTLD_DEFAULT, "xpc_dictionary_get_int64");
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
        _subtitle = @"Reachable sb=0 Mach services & active schema checks";
        _icon = @"antenna.radiowaves.left.and.right";
        _section = KPTestSectionKernelProbes;
    }
    return self;
}

- (NSString *)formatReply:(xpc_object_t)reply api:(const KPXPCAPI *)xpc {
    if (!reply) return @"NULL_REPLY";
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
    if (dstr.length > 320) {
        dstr = [[dstr substringToIndex:320] stringByAppendingString:@"..."];
    }
    return [NSString stringWithFormat:@"type=%s %@", tname ?: "?", dstr];
}

- (NSString *)sendDict:(xpc_object_t)msg onConn:(xpc_connection_t)conn timeoutMs:(int64_t)timeoutMs api:(const KPXPCAPI *)xpc onRawReply:(void (^ _Nullable)(xpc_object_t reply))onRawReply {
    if (!conn) return @"conn=NULL";

    __block NSString *replySummary = @"TIMEOUT";
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    xpc->setHandler(conn, ^(xpc_object_t event) {
        (void)event;
    });
    xpc->resume(conn);

    dispatch_queue_t rq = dispatch_queue_create("com.stealth.kexproofv5.xpc", DISPATCH_QUEUE_SERIAL);
    xpc->sendWithReply(conn, msg, rq, ^(xpc_object_t reply) {
        if (onRawReply && reply) onRawReply(reply);
        replySummary = [self formatReply:reply api:xpc];
        dispatch_semaphore_signal(sem);
    });

    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, timeoutMs * NSEC_PER_MSEC));
    xpc->cancel(conn);
    return replySummary;
}

- (NSString *)sendDict:(xpc_object_t)msg toService:(const char *)name timeoutMs:(int64_t)timeoutMs api:(const KPXPCAPI *)xpc {
    xpc_connection_t conn = xpc->create(name, NULL, 0);
    return [self sendDict:msg onConn:conn timeoutMs:timeoutMs api:xpc onRawReply:nil];
}

- (NSString *)probeService:(const char *)name note:(const char *)note api:(const KPXPCAPI *)xpc {
    int sb = KPSandboxCheckSoft("mach-lookup", 2, name);
    xpc_object_t ping = xpc->dictCreate(NULL, NULL, 0);
    if (xpc->dictSetString) {
        xpc->dictSetString(ping, "kp_probe", "status");
    }
    NSString *reply = [self sendDict:ping toService:name timeoutMs:800 api:xpc];
    return [NSString stringWithFormat:@"  %-48s sb=%d %@ (%s)\n", name, sb, reply, note];
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== KexProofV5 · XPC Daemon Reachability (sb=0 active) ===\n"];
    [report appendFormat:@"iOS %@ uid=%d\n\n", UIDevice.currentDevice.systemVersion, getuid()];

    const KPXPCAPI *xpc = KPGetXPCAPI();
    if (!xpc->ready) {
        [report appendString:@"XPC symbols unavailable\nVERDICT: XPC_UNAVAILABLE\n"];
        return report;
    }

    [report appendString:@"--- Phase 1: Reachable sb=0 Service Matrix ---\n"];
    struct { const char *name; const char *note; } services[] = {
        { "com.apple.containermanagerd", "Container manager" },
        { "com.apple.coremedia.mediaplaybackd.bytestream.xpc", "CoreMedia ByteStream" },
        { "com.apple.securityd", "Security daemon" },
        { "com.apple.tccd", "TCC daemon" },
        { "com.apple.analyticsd", "CoreAnalytics daemon" }
    };
    size_t count = sizeof(services) / sizeof(services[0]);
    for (size_t i = 0; i < count; i++) {
        [report appendString:[self probeService:services[i].name note:services[i].note api:xpc]];
    }

    [report appendString:@"\n--- Phase 2: sb=0 Schema & Sub-Endpoint Probes ---\n"];
    if (xpc->dictSetString && xpc->dictSetInt64) {
        xpc_object_t mcmQ = xpc->dictCreate(NULL, NULL, 0);
        xpc->dictSetInt64(mcmQ, "Command", 0);
        xpc->dictSetInt64(mcmQ, "ContainerClass", 2);
        xpc->dictSetString(mcmQ, "Identifier", "com.stealth.kexproofv5.ZK3K3TZ6JR");
        xpc->dictSetInt64(mcmQ, "Flags", 0x100000000LL);
        [report appendFormat:@"  containermanagerd [QuerySelf] -> %@\n",
         [self sendDict:mcmQ toService:"com.apple.containermanagerd" timeoutMs:800 api:xpc]];

        xpc_object_t cm1 = xpc->dictCreate(NULL, NULL, 0);
        xpc->dictSetString(cm1, "op", "ping");
        xpc_connection_t cmConn = xpc->create("com.apple.coremedia.mediaplaybackd.bytestream.xpc", NULL, 0);
        __block xpc_connection_t subConn = NULL;
        __block int64_t tok = -1;
        __block int64_t errRet = 0;
        __block NSString *epTypeStr = @"none";
        NSString *cmReply = [self sendDict:cm1 onConn:cmConn timeoutMs:800 api:xpc onRawReply:^(xpc_object_t cmRaw) {
            if (xpc->dictGetValue && xpc->createFromEndpoint) {
                xpc_object_t gotEp = xpc->dictGetValue(cmRaw, ".ProcessStateMonitorEndpoint");
                tok = xpc->dictGetInt64 ? xpc->dictGetInt64(cmRaw, ".Token") : -1;
                errRet = xpc->dictGetInt64 ? xpc->dictGetInt64(cmRaw, ".ErrorReturn") : 0;
                const char *epType = (gotEp && xpc->getType) ? xpc->typeName(xpc->getType(gotEp)) : "none";
                epTypeStr = epType ? [NSString stringWithUTF8String:epType] : @"?";
                if (gotEp && epType && strcmp(epType, "endpoint") == 0) {
                    subConn = xpc->createFromEndpoint(gotEp);
                }
            }
        }];
        [report appendFormat:@"  mediaplaybackd [op=ping] -> %@ (tok=%lld err=%lld ep=%@)\n",
         cmReply, tok, errRet, epTypeStr];
        if (subConn) {
            xpc_object_t subPing = xpc->dictCreate(NULL, NULL, 0);
            xpc->dictSetString(subPing, "kp_probe", "ping");
            [report appendFormat:@"  mediaplaybackd subEndpoint -> %@\n",
             [self sendDict:subPing onConn:subConn timeoutMs:800 api:xpc onRawReply:nil]];
        }

        xpc_object_t tccMsg = xpc->dictCreate(NULL, NULL, 0);
        xpc->dictSetString(tccMsg, "function", "TCCAccessCopyInformation");
        xpc->dictSetString(tccMsg, "service", "kTCCServicePhotos");
        [report appendFormat:@"  tccd [TCCAccessCopyInformation] -> %@\n",
         [self sendDict:tccMsg toService:"com.apple.tccd" timeoutMs:800 api:xpc]];
    }

    [report appendString:@"\nVERDICT: XPC_MATRIX_COMPLETE\n"];
    return report;
}

@end
