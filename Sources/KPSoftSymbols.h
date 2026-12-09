#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <unistd.h>

NS_ASSUME_NONNULL_BEGIN

typedef mach_port_t kp_io_object_t;
typedef kp_io_object_t kp_io_service_t;
typedef kp_io_object_t kp_io_connect_t;

typedef CFMutableDictionaryRef (*KPIOServiceMatchingFn)(const char *name);
typedef kp_io_service_t (*KPIOServiceGetMatchingServiceFn)(mach_port_t mainPort, CFDictionaryRef matching);
typedef kern_return_t (*KPIOServiceGetMatchingServicesFn)(mach_port_t mainPort, CFDictionaryRef matching, kp_io_object_t *existing);
typedef kern_return_t (*KPIOServiceOpenFn)(kp_io_service_t service, task_port_t owningTask, uint32_t type, kp_io_connect_t *connect);
typedef kern_return_t (*KPIOServiceCloseFn)(kp_io_connect_t connect);
typedef kern_return_t (*KPIOObjectReleaseFn)(kp_io_object_t object);
typedef CFStringRef _Nullable (*KPIOObjectCopyClassFn)(kp_io_object_t object);
typedef CFTypeRef (*KPIORegistryEntryCreateCFPropertyFn)(kp_io_object_t entry, CFStringRef key, CFAllocatorRef allocator, uint32_t options);
typedef kern_return_t (*KPIORegistryEntryCreateCFPropertiesFn)(kp_io_object_t entry, CFMutableDictionaryRef _Nullable * _Nonnull properties, CFAllocatorRef allocator, uint32_t options);
typedef kern_return_t (*KPIOConnectCallMethodFn)(kp_io_connect_t connection, uint32_t selector, const uint64_t *input, uint32_t inputCnt, const void *inputStruct, size_t inputStructCnt, uint64_t *output, uint32_t *outputCnt, void *outputStruct, size_t *outputStructCnt);
typedef kern_return_t (*KPIOConnectCallAsyncMethodFn)(kp_io_connect_t connection, uint32_t selector, mach_port_t wake_port, uint64_t *reference, uint32_t referenceCnt, const uint64_t *input, uint32_t inputCnt, const void *inputStruct, size_t inputStructCnt, uint64_t *output, uint32_t *outputCnt, void *outputStruct, size_t *outputStructCnt);
typedef kern_return_t (*KPIOConnectCallAsyncStructMethodFn)(kp_io_connect_t connection, uint32_t selector, mach_port_t wake_port, uint64_t *reference, uint32_t referenceCnt, const void *inputStruct, size_t inputStructCnt, void *outputStruct, size_t *outputStructCnt);
typedef kern_return_t (*KPIOConnectMapMemoryFn)(kp_io_connect_t connect, uint32_t memoryType, task_port_t intoTask, mach_vm_address_t *atAddress, mach_vm_size_t *ofSize, uint32_t options);
typedef kern_return_t (*KPIOConnectUnmapMemoryFn)(kp_io_connect_t connect, uint32_t memoryType, task_port_t fromTask, mach_vm_address_t atAddress);
typedef kern_return_t (*KPIOConnectAddClientFn)(kp_io_connect_t connect, kp_io_connect_t client);
typedef kern_return_t (*KPIOConnectSetCFPropertiesFn)(kp_io_connect_t connect, CFTypeRef properties);
typedef kern_return_t (*KPIOConnectSetCFPropertyFn)(kp_io_connect_t connect, CFStringRef propertyName, CFTypeRef property);
typedef kern_return_t (*KPIORegistryEntrySetCFPropertiesFn)(kp_io_object_t entry, CFTypeRef properties);
typedef kern_return_t (*KPIORegistryEntryGetChildIteratorFn)(kp_io_object_t entry, const char *plane, kp_io_object_t *iterator);
typedef kern_return_t (*KPIORegistryEntryGetParentIteratorFn)(kp_io_object_t entry, const char *plane, kp_io_object_t *iterator);
typedef kern_return_t (*KPIORegistryEntryGetNameFn)(kp_io_object_t entry, char *name);
typedef kp_io_object_t (*KPIOIteratorNextFn)(kp_io_object_t iterator);
typedef kern_return_t (*KPIOConnectSetNotificationPortFn)(kp_io_connect_t connect, uint32_t type, mach_port_t port, uintptr_t reference);
typedef kern_return_t (*KPIOConnectTrap0Fn)(kp_io_connect_t connect, uint32_t index);

typedef struct {
    BOOL ready;
    KPIOServiceMatchingFn matching;
    KPIOServiceGetMatchingServiceFn getMatchingService;
    KPIOServiceGetMatchingServicesFn getMatchingServices;
    KPIOServiceOpenFn serviceOpen;
    KPIOServiceCloseFn serviceClose;
    KPIOObjectReleaseFn objectRelease;
    KPIOObjectCopyClassFn objectCopyClass;
    KPIORegistryEntryCreateCFPropertyFn createCFProperty;
    KPIORegistryEntryCreateCFPropertiesFn createCFProperties;
    KPIOConnectCallMethodFn callMethod;
    KPIOConnectCallAsyncMethodFn callAsyncMethod;
    KPIOConnectCallAsyncStructMethodFn callAsyncStructMethod;
    KPIOConnectMapMemoryFn mapMemory;
    KPIOConnectUnmapMemoryFn unmapMemory;
    KPIOConnectAddClientFn addClient;
    KPIOConnectSetCFPropertiesFn setCFProperties;
    KPIOConnectSetCFPropertyFn setCFProperty;
    KPIORegistryEntrySetCFPropertiesFn regSetCFProperties;
    KPIORegistryEntryGetChildIteratorFn getChildIterator;
    KPIORegistryEntryGetParentIteratorFn getParentIterator;
    KPIORegistryEntryGetNameFn entryGetName;
    KPIOIteratorNextFn iteratorNext;
    KPIOConnectSetNotificationPortFn setNotificationPort;
    KPIOConnectTrap0Fn connectTrap0;
} KPIOKitAPI;

static inline const KPIOKitAPI *KPGetIOKitAPI(void) {
    static KPIOKitAPI api;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        void *h = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
        if (!h) return;
        api.matching = (KPIOServiceMatchingFn)dlsym(h, "IOServiceMatching");
        api.getMatchingService = (KPIOServiceGetMatchingServiceFn)dlsym(h, "IOServiceGetMatchingService");
        api.getMatchingServices = (KPIOServiceGetMatchingServicesFn)dlsym(h, "IOServiceGetMatchingServices");
        api.serviceOpen = (KPIOServiceOpenFn)dlsym(h, "IOServiceOpen");
        api.serviceClose = (KPIOServiceCloseFn)dlsym(h, "IOServiceClose");
        api.objectRelease = (KPIOObjectReleaseFn)dlsym(h, "IOObjectRelease");
        api.objectCopyClass = (KPIOObjectCopyClassFn)dlsym(h, "IOObjectCopyClass");
        api.createCFProperty = (KPIORegistryEntryCreateCFPropertyFn)dlsym(h, "IORegistryEntryCreateCFProperty");
        api.createCFProperties = (KPIORegistryEntryCreateCFPropertiesFn)dlsym(h, "IORegistryEntryCreateCFProperties");
        api.callMethod = (KPIOConnectCallMethodFn)dlsym(h, "IOConnectCallMethod");
        api.callAsyncMethod = (KPIOConnectCallAsyncMethodFn)dlsym(h, "IOConnectCallAsyncMethod");
        api.callAsyncStructMethod = (KPIOConnectCallAsyncStructMethodFn)dlsym(h, "IOConnectCallAsyncStructMethod");
        api.mapMemory = (KPIOConnectMapMemoryFn)dlsym(h, "IOConnectMapMemory64");
        if (!api.mapMemory) api.mapMemory = (KPIOConnectMapMemoryFn)dlsym(h, "IOConnectMapMemory");
        api.unmapMemory = (KPIOConnectUnmapMemoryFn)dlsym(h, "IOConnectUnmapMemory64");
        if (!api.unmapMemory) api.unmapMemory = (KPIOConnectUnmapMemoryFn)dlsym(h, "IOConnectUnmapMemory");
        api.addClient = (KPIOConnectAddClientFn)dlsym(h, "IOConnectAddClient");
        api.setCFProperties = (KPIOConnectSetCFPropertiesFn)dlsym(h, "IOConnectSetCFProperties");
        api.setCFProperty = (KPIOConnectSetCFPropertyFn)dlsym(h, "IOConnectSetCFProperty");
        api.regSetCFProperties = (KPIORegistryEntrySetCFPropertiesFn)dlsym(h, "IORegistryEntrySetCFProperties");
        api.getChildIterator = (KPIORegistryEntryGetChildIteratorFn)dlsym(h, "IORegistryEntryGetChildIterator");
        api.getParentIterator = (KPIORegistryEntryGetParentIteratorFn)dlsym(h, "IORegistryEntryGetParentIterator");
        api.entryGetName = (KPIORegistryEntryGetNameFn)dlsym(h, "IORegistryEntryGetName");
        api.iteratorNext = (KPIOIteratorNextFn)dlsym(h, "IOIteratorNext");
        api.setNotificationPort = (KPIOConnectSetNotificationPortFn)dlsym(h, "IOConnectSetNotificationPort");
        api.connectTrap0 = (KPIOConnectTrap0Fn)dlsym(h, "IOConnectTrap0");
        api.ready = (api.matching && api.getMatchingService && api.serviceOpen && api.serviceClose && api.objectRelease);
    });
    return &api;
}

static inline NSString * _Nullable KPCopyIOObjectClassName(const KPIOKitAPI *io, kp_io_object_t obj) {
    if (!io || !io->objectCopyClass || !obj) return nil;
    CFStringRef cls = io->objectCopyClass(obj);
    if (!cls) return nil;
    return CFBridgingRelease(cls);
}

typedef int (*KPSandboxCheckFn)(pid_t pid, const char *operation, int type, ...);

static inline int KPSandboxCheckSoft(const char *operation, int filterType, const char *arg) {
    static KPSandboxCheckFn fn;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        void *h = dlopen("/usr/lib/system/libsystem_sandbox.dylib", RTLD_LAZY);
        if (!h) h = dlopen("/usr/lib/system/libsystem_kernel.dylib", RTLD_LAZY);
        if (h) fn = (KPSandboxCheckFn)dlsym(h, "sandbox_check");
    });
    if (!fn) return -2;
    return fn(getpid(), operation, filterType, arg);
}

typedef CFTypeRef (*KPSecTaskCreateFromSelfFn)(CFAllocatorRef allocator);
typedef CFTypeRef (*KPSecTaskCopyValueForEntitlementFn)(CFTypeRef task, CFStringRef entitlement, CFErrorRef *error);

static inline id _Nullable KPCopySelfEntitlementValue(NSString *key) {
    static KPSecTaskCreateFromSelfFn createFn;
    static KPSecTaskCopyValueForEntitlementFn copyFn;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        void *h = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY);
        if (h) {
            createFn = (KPSecTaskCreateFromSelfFn)dlsym(h, "SecTaskCreateFromSelf");
            copyFn = (KPSecTaskCopyValueForEntitlementFn)dlsym(h, "SecTaskCopyValueForEntitlement");
        }
    });
    if (!createFn || !copyFn) return nil;
    CFTypeRef task = createFn(kCFAllocatorDefault);
    if (!task) return nil;
    CFErrorRef err = NULL;
    CFTypeRef val = copyFn(task, (__bridge CFStringRef)key, &err);
    CFRelease(task);
    if (err) CFRelease(err);
    if (!val) return nil;
    return CFBridgingRelease(val);
}

NS_ASSUME_NONNULL_END
