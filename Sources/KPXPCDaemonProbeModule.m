#import "KPXPCDaemonProbeModule.h"
#import "KPSoftSymbols.h"
#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <objc/runtime.h>

@interface NSObject (KPNSXPCShim)
+ (id)interfaceWithProtocol:(Protocol *)protocol;
- (instancetype)initWithMachServiceName:(NSString *)name options:(NSUInteger)options;
- (void)setRemoteObjectInterface:(id)interface;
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

- (NSString *)sendDict:(xpc_object_t)msg onConn:(xpc_connection_t)conn timeoutMs:(int64_t)timeoutMs api:(const KPXPCAPI *)xpc outRawReply:(xpc_object_t _Nullable * _Nullable)outRawReply {
    if (!conn) return @"conn=NULL";

    __block NSString *replySummary = @"TIMEOUT";
    __block xpc_object_t captured = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    xpc->setHandler(conn, ^(xpc_object_t event) {
        (void)event;
    });
    xpc->resume(conn);

    dispatch_queue_t rq = dispatch_queue_create("com.stealth.kexproofv5.xpc", DISPATCH_QUEUE_SERIAL);
    xpc->sendWithReply(conn, msg, rq, ^(xpc_object_t reply) {
        captured = reply;
        replySummary = [self formatReply:reply api:xpc];
        dispatch_semaphore_signal(sem);
    });

    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, timeoutMs * NSEC_PER_MSEC));
    if (outRawReply) *outRawReply = captured;
    xpc->cancel(conn);
    return replySummary;
}

- (NSString *)sendDict:(xpc_object_t)msg toService:(const char *)name timeoutMs:(int64_t)timeoutMs api:(const KPXPCAPI *)xpc {
    xpc_connection_t conn = xpc->create(name, NULL, 0);
    return [self sendDict:msg onConn:conn timeoutMs:timeoutMs api:xpc outRawReply:NULL];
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
        { "com.apple.pasteboard.pasted", "Pasteboard daemon" }
    };
    size_t count = sizeof(services) / sizeof(services[0]);
    for (size_t i = 0; i < count; i++) {
        [report appendString:[self probeService:services[i].name note:services[i].note api:xpc]];
    }

    [report appendString:@"\n--- Phase 2: sb=0 Schema, Sub-Endpoint & NSXPC Probes ---\n"];
    if (xpc->dictSetString && xpc->dictSetInt64) {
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

        xpc_object_t cm1 = xpc->dictCreate(NULL, NULL, 0);
        xpc->dictSetString(cm1, "op", "ping");
        xpc_connection_t cmConn = xpc->create("com.apple.coremedia.mediaplaybackd.bytestream.xpc", NULL, 0);
        xpc_object_t cmRaw = nil;
        NSString *cmReply = [self sendDict:cm1 onConn:cmConn timeoutMs:1200 api:xpc outRawReply:&cmRaw];
        [report appendFormat:@"  mediaplaybackd [op=ping] -> %@\n", cmReply];
        if (cmRaw && xpc->dictGetValue && xpc->createFromEndpoint) {
            xpc_object_t ep = xpc->dictGetValue(cmRaw, ".ProcessStateMonitorEndpoint");
            int64_t tok = xpc->dictGetInt64 ? xpc->dictGetInt64(cmRaw, ".Token") : -1;
            int64_t errRet = xpc->dictGetInt64 ? xpc->dictGetInt64(cmRaw, ".ErrorReturn") : 0;
            const char *epType = (ep && xpc->getType) ? xpc->typeName(xpc->getType(ep)) : "none";
            [report appendFormat:@"  mediaplaybackd parsed: token=%lld err=%lld epType=%s\n", tok, errRet, epType ?: "?"];
            if (ep && epType && strcmp(epType, "endpoint") == 0) {
                xpc_connection_t subConn = xpc->createFromEndpoint(ep);
                xpc_object_t subPing = xpc->dictCreate(NULL, NULL, 0);
                xpc->dictSetString(subPing, "kp_probe", "ping");
                NSString *subReply = [self sendDict:subPing onConn:subConn timeoutMs:1200 api:xpc outRawReply:NULL];
                [report appendFormat:@"  mediaplaybackd subEndpoint [kp_probe=ping] -> %@\n", subReply];
            }
        }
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
                [report appendFormat:@"  GS permanentStorage(alloc=YES)=%@ err=%@\n",
                 allocStore ? [allocStore description] : @"nil", allocErr ? allocErr.localizedDescription : @"none"];
                if (allocStore) {
                    SEL stageSel = NSSelectorFromString(@"stagingURLforCreatingAdditionWithError:");
                    if ([allocStore respondsToSelector:stageSel]) {
                        NSError *stErr = nil;
                        NSURL *(*stFn)(id, SEL, NSError **) = (NSURL *(*)(id, SEL, NSError **))[allocStore methodForSelector:stageSel];
                        NSURL *stURL = stFn(allocStore, stageSel, &stErr);
                        [report appendFormat:@"  GS stagingURL=%@ err=%@\n",
                         stURL ? stURL.path : @"nil", stErr ? stErr.localizedDescription : @"none"];
                        if (stURL) [[NSFileManager defaultManager] removeItemAtURL:stURL error:nil];
                    }
                    SEL addsSel = NSSelectorFromString(@"additionsWithNames:inNameSpace:error:");
                    if ([allocStore respondsToSelector:addsSel]) {
                        NSError *adErr = nil;
                        NSArray *(*adFn)(id, SEL, NSArray *, NSString *, NSError **) =
                            (NSArray *(*)(id, SEL, NSArray *, NSString *, NSError **))[allocStore methodForSelector:addsSel];
                        NSArray *adds = adFn(allocStore, addsSel, @[@"kp_test"], @"com.apple.documentversions", &adErr);
                        [report appendFormat:@"  GS additionsWithNames=%lu err=%@\n",
                         (unsigned long)adds.count, adErr ? adErr.localizedDescription : @"none"];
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
    [report appendFormat:@"  libsystem_containermanager: create=%p setIds=%p flags=%p lastErr=%p getPath=%p\n",
     cmCreate, cmSetIds, cmSetFlags, cmGetLastErr, cmGetPath];
    if (cmCreate && cmGetSingle && cmFree) {
        typedef void *(*KPCMCreateFn)(uint64_t classId, uint64_t flags, void *persona);
        typedef void (*KPCMSetClassFn)(void *q, uint64_t classId);
        typedef void (*KPCMSetIdsFn)(void *q, xpc_object_t ids);
        typedef void *(*KPCMGetSingleFn)(void *q);
        typedef void *(*KPCMGetLastErrFn)(void *q);
        typedef char *(*KPCMErrDescFn)(void *err);
        typedef void (*KPCMFreeFn)(void *q);
        typedef const char *(*KPCMGetStrFn)(void *c);
        typedef xpc_object_t (*KPXPCArrayCreateFn)(const void *objects, size_t count);
        typedef void (*KPXPCArrayAppendFn)(xpc_object_t xarray, xpc_object_t value);
        typedef xpc_object_t (*KPXPCStringCreateFn)(const char *string);

        for (uint64_t clsId = 2; clsId <= 4; clsId += 2) {
            void *qObj = ((KPCMCreateFn)cmCreate)(clsId, 0, NULL);
            if (!qObj) {
                [report appendFormat:@"  container_query(class=%llu) create=NULL\n", clsId];
                continue;
            }
            if (cmSetCls) ((KPCMSetClassFn)cmSetCls)(qObj, clsId);
            if (clsId == 2 && cmSetIds) {
                KPXPCArrayCreateFn xArrCreate = (KPXPCArrayCreateFn)dlsym(RTLD_DEFAULT, "xpc_array_create");
                KPXPCArrayAppendFn xArrAppend = (KPXPCArrayAppendFn)dlsym(RTLD_DEFAULT, "xpc_array_append_value");
                KPXPCStringCreateFn xStrCreate = (KPXPCStringCreateFn)dlsym(RTLD_DEFAULT, "xpc_string_create");
                if (xArrCreate && xArrAppend && xStrCreate) {
                    xpc_object_t sObj = xStrCreate("com.stealth.kexproofv5.ZK3K3TZ6JR");
                    xpc_object_t arr = xArrCreate(NULL, 0);
                    if (arr && sObj) {
                        xArrAppend(arr, sObj);
                        ((KPCMSetIdsFn)cmSetIds)(qObj, arr);
                    }
                }
            }
            void *res = ((KPCMGetSingleFn)cmGetSingle)(qObj);
            const char *cpath = (res && cmGetPath) ? ((KPCMGetStrFn)cmGetPath)(res) : NULL;
            const char *cident = (res && cmGetIdent) ? ((KPCMGetStrFn)cmGetIdent)(res) : NULL;
            void *qErr = cmGetLastErr ? ((KPCMGetLastErrFn)cmGetLastErr)(qObj) : NULL;
            char *errStr = (qErr && cmErrDesc) ? ((KPCMErrDescFn)cmErrDesc)(qErr) : NULL;
            [report appendFormat:@"  container_query(class=%llu) res=%p id=%s path=%s err=%s\n",
             clsId, res, cident ?: "<nil>", cpath ?: "<nil>", errStr ?: "<none>"];
            if (errStr) free(errStr);
            ((KPCMFreeFn)cmFree)(qObj);
        }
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
        for (NSNumber *opt in @[@0, @4096 /* NSXPCConnectionPrivileged */]) {
            id nx = [(id)[nxCls alloc] initWithMachServiceName:@"com.apple.revisiond" options:opt.unsignedIntegerValue];
            id iface = [ifaceCls interfaceWithProtocol:gsProto ?: @protocol(NSObject)];
            [nx setRemoteObjectInterface:iface];

            __block NSString *nxStatus = @"LIVE";
            dispatch_semaphore_t nxSem = dispatch_semaphore_create(0);
            [nx setInterruptionHandler:^{ nxStatus = @"INTERRUPTED"; dispatch_semaphore_signal(nxSem); }];
            [nx setInvalidationHandler:^{ nxStatus = @"INVALIDATED"; dispatch_semaphore_signal(nxSem); }];
            [nx resume];
            id proxy = [nx remoteObjectProxyWithErrorHandler:^(NSError *err) {
                nxStatus = [NSString stringWithFormat:@"ERR(%@:%ld)", err.domain, (long)err.code];
                dispatch_semaphore_signal(nxSem);
            }];
            (void)proxy;
            dispatch_semaphore_wait(nxSem, dispatch_time(DISPATCH_TIME_NOW, 500 * NSEC_PER_MSEC));
            [nx invalidate];
            [report appendFormat:@"  NSXPC revisiond (opt=%lu proto=%s): %@\n",
             (unsigned long)opt.unsignedIntegerValue, gsProto ? "GSProtocol" : "NSObject", nxStatus];
        }
    } else {
        [report appendString:@"  NSXPCConnection class unavailable in runtime\n"];
    }

    [report appendString:@"\nVERDICT: XPC_MATRIX_COMPLETE\n"];
    return report;
}

@end
