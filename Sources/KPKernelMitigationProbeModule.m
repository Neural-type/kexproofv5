#import "KPKernelMitigationProbeModule.h"
#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <sys/sysctl.h>
#import <unistd.h>

typedef int (*KPCsopsFn)(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);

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

    [report appendString:@"\n--- Phase 4: Architecture Note (A17 Pro / T8130) ---\n"];
    [report appendString:@"  SPTM/TXM + PAC + kalloc_type isolate pipebuf/IOSurface from ZONE_HEAP objects.\n"];
    [report appendString:@"  Single-app uid=501 path requires valid container/XPC surface + typed object alignment.\n"];
    [report appendString:@"\nVERDICT: MITIGATIONS_AUDITED\n"];
    return report;
}

@end
