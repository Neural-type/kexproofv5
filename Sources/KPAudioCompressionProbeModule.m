#import "KPAudioCompressionProbeModule.h"
#import "KPSoftSymbols.h"
#import <UIKit/UIKit.h>
#import <AVFoundation/AVFoundation.h>
#import <AudioToolbox/AudioToolbox.h>
#import <CoreGraphics/CoreGraphics.h>
#import <dlfcn.h>
#import <string.h>

typedef struct {
    CFTypeRef capturedSample;
    CFTypeRef capturedFmt;
    OSStatus status;
    uint32_t infoFlags;
} KPVTEncCapCtx;

static void KPVTEncOutputCB(void *outputCallbackRefCon, void *sourceFrameRefCon, OSStatus status, uint32_t infoFlags, CFTypeRef sampleBuffer) {
    (void)sourceFrameRefCon;
    KPVTEncCapCtx *ctx = (KPVTEncCapCtx *)outputCallbackRefCon;
    if (!ctx) return;
    ctx->status = status;
    ctx->infoFlags = infoFlags;
    if (sampleBuffer && !ctx->capturedSample) {
        ctx->capturedSample = CFRetain(sampleBuffer);
    }
}

typedef size_t (*KPCompressionFn)(uint8_t *dst, size_t dstSize, const uint8_t *src, size_t srcSize, void *scratch, int algo);

typedef struct {
    uint8_t frame[1280];
    uint32_t frameBytes;
    uint32_t sent;
    AudioStreamPacketDescription pktDesc;
} KPAC3FeedCtx;

typedef struct {
    uint8_t *buf;
    size_t capBytes;
    size_t bitPos;
} KPAC3BitWriter;

static void KPAC3PutBits(KPAC3BitWriter *bw, uint32_t val, int nbits) {
    for (int i = nbits - 1; i >= 0; i--) {
        size_t byteIdx = bw->bitPos >> 3;
        if (byteIdx < bw->capBytes && ((val >> i) & 1U)) {
            bw->buf[byteIdx] |= (uint8_t)(1U << (7U - (bw->bitPos & 7U)));
        }
        bw->bitPos++;
    }
}

static uint16_t KPAC3Crc16(const uint8_t *buf, size_t len) {
    uint16_t crc = 0;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint16_t)buf[i] << 8;
        for (int b = 0; b < 8; b++) {
            if (crc & 0x8000U) {
                crc = (uint16_t)((crc << 1) ^ 0x8005U);
            } else {
                crc = (uint16_t)(crc << 1);
            }
        }
    }
    return crc;
}

static uint16_t KPAC3Crc1Prefix(const uint8_t *buf, size_t len) {
    uint16_t crc = KPAC3Crc16(buf, len);
    size_t steps = len * 8 + 16;
    for (size_t i = 0; i < steps; i++) {
        if (crc & 1U) {
            crc = (uint16_t)(((crc ^ 0x8005U) >> 1) | 0x8000U);
        } else {
            crc = (uint16_t)(crc >> 1);
        }
    }
    return crc;
}

static OSStatus KPAC3InputDataProc(AudioConverterRef inAudioConverter,
                                    UInt32 *ioNumberDataPackets,
                                    AudioBufferList *ioData,
                                    AudioStreamPacketDescription **outDataPacketDescription,
                                    void *inUserData) {
    (void)inAudioConverter;
    KPAC3FeedCtx *ctx = (KPAC3FeedCtx *)inUserData;
    if (!ctx || ctx->sent > 0) {
        *ioNumberDataPackets = 0;
        if (outDataPacketDescription) *outDataPacketDescription = NULL;
        if (ioData && ioData->mNumberBuffers > 0) {
            ioData->mBuffers[0].mDataByteSize = 0;
            ioData->mBuffers[0].mData = NULL;
        }
        return noErr;
    }
    ctx->sent = 1;
    *ioNumberDataPackets = 1;
    ctx->pktDesc.mStartOffset = 0;
    ctx->pktDesc.mVariableFramesInPacket = 0;
    ctx->pktDesc.mDataByteSize = ctx->frameBytes;
    if (outDataPacketDescription) {
        *outDataPacketDescription = &ctx->pktDesc;
    }
    if (ioData && ioData->mNumberBuffers > 0) {
        ioData->mBuffers[0].mNumberChannels = 2;
        ioData->mBuffers[0].mDataByteSize = ctx->frameBytes;
        ioData->mBuffers[0].mData = ctx->frame;
    }
    return noErr;
}

@interface KPAudioCompressionProbeModule ()
@property (nonatomic, copy) NSString *identifier;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *subtitle;
@property (nonatomic, copy) NSString *icon;
@property (nonatomic, assign) KPTestSection section;
@end

@implementation KPAudioCompressionProbeModule

- (instancetype)init {
    self = [super init];
    if (self) {
        _identifier = @"v5.audio.compress";
        _title = @"Compression, HID & Audio Surface";
        _subtitle = @"27.2 diffs: libcompression, IOHID fast-path (no-TCC in 27.0.1), AVAudioSession";
        _icon = @"waveform.path.ecg";
        _section = KPTestSectionKernelProbes;
    }
    return self;
}

- (NSString *)runReport {
    NSMutableString *report = [NSMutableString string];
    [report appendString:@"=== KexProofV5 · Compression, HID & Audio Surface ===\n"];
    [report appendFormat:@"iOS %@ uid=%d\n", UIDevice.currentDevice.systemVersion, getuid()];

    [report appendString:@"\n--- Phase 1: libcompression Round-Trip Check ---\n"];
    void *compH = dlopen("/usr/lib/libcompression.dylib", RTLD_LAZY);
    KPCompressionFn enc = compH ? (KPCompressionFn)dlsym(compH, "compression_encode_buffer") : NULL;
    KPCompressionFn dec = compH ? (KPCompressionFn)dlsym(compH, "compression_decode_buffer") : NULL;
    if (enc && dec) {
        struct { const char *name; int algo; } algos[] = {
            { "LZ4", 0x100 },
            { "ZLIB", 0x505 },
            { "LZFSE", 0x801 }
        };
        uint8_t src[512];
        memset(src, 'K', sizeof(src));
        for (size_t i = 0; i < sizeof(algos) / sizeof(algos[0]); i++) {
            uint8_t dst[1024];
            uint8_t out[512];
            size_t csz = enc(dst, sizeof(dst), src, sizeof(src), NULL, algos[i].algo);
            size_t dsz = csz ? dec(out, sizeof(out), dst, csz, NULL, algos[i].algo) : 0;
            BOOL match = (dsz == sizeof(src) && memcmp(src, out, sizeof(src)) == 0);
            [report appendFormat:@"  %-5s round-trip: enc=%zu dec=%zu match=%@\n", algos[i].name, csz, dsz, match ? @"YES" : @"NO"];
        }
        // Phase 1B: 27.2 libcompression / kec.Compression bounds checks (dstSize=1,7,16,17 + distance overflow)
        uint8_t malLz4[16] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
        uint8_t malLz4Dist[16] = { 0x1f, 'A', 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
        uint8_t malLzfse[16] = { 'b', 'v', 'x', '2', 0x00, 0x04, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00 };
        uint8_t malZlib[16] = { 0x78, 0x9c, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
        uint8_t malOut[512] = {0};
        size_t lz4Trunc = dec(malOut, sizeof(malOut), malLz4, sizeof(malLz4), NULL, 0x100);
        size_t lz4Dist = dec(malOut, 16, malLz4Dist, sizeof(malLz4Dist), NULL, 0x100);
        size_t lz4Tiny1 = dec(malOut, 1, malLz4Dist, 4, NULL, 0x100);
        size_t lzfseTrunc = dec(malOut, sizeof(malOut), malLzfse, sizeof(malLzfse), NULL, 0x801);
        size_t lzfseTiny7 = dec(malOut, 7, malLzfse, sizeof(malLzfse), NULL, 0x801);
        size_t zlibBad = dec(malOut, 17, malZlib, sizeof(malZlib), NULL, 0x505);
        [report appendFormat:@"  malformed decode bounds: lz4=%zu lz4Dist=%zu lz4_1B=%zu lzfse=%zu lzfse_7B=%zu zlib_17B=%zu\n",
         lz4Trunc, lz4Dist, lz4Tiny1, lzfseTrunc, lzfseTiny7, zlibBad];

        // Phase 1C: 27.2.1 (149715) libcompression BLOCK_SWITCH & lz4raw_decode_buffer bounds
        uint8_t blkSrc[4096];
        for (size_t bi = 0; bi < sizeof(blkSrc); bi++) {
            blkSrc[bi] = (uint8_t)((bi < 1536) ? (bi & 0x0f) : ((bi * 131 + 7) & 0xff));
        }
        uint8_t lzfseComp[8192] = {0};
        uint8_t lz4RawComp[8192] = {0};
        size_t lzfseCs = enc(lzfseComp, sizeof(lzfseComp), blkSrc, sizeof(blkSrc), NULL, 0x801);
        size_t lz4RawCs = enc(lz4RawComp, sizeof(lz4RawComp), blkSrc, sizeof(blkSrc), NULL, 0x101);
        uint8_t blkOut[4096] = {0};
        size_t lzfseRt = lzfseCs ? dec(blkOut, sizeof(blkOut), lzfseComp, lzfseCs, NULL, 0x801) : 0;
        size_t lzfseOut1 = lzfseCs ? dec(blkOut, 1, lzfseComp, lzfseCs, NULL, 0x801) : 0;
        size_t lzfseOut15 = lzfseCs ? dec(blkOut, 15, lzfseComp, lzfseCs, NULL, 0x801) : 0;
        size_t lzfseMut = 0;
        if (lzfseCs > 32) {
            uint8_t mutLzfse[8192];
            memcpy(mutLzfse, lzfseComp, lzfseCs);
            mutLzfse[12] ^= 0xff;
            mutLzfse[24] = 0xff;
            mutLzfse[25] = 0xff;
            lzfseMut = dec(blkOut, sizeof(blkOut), mutLzfse, lzfseCs, NULL, 0x801);
        }
        size_t lz4RawRt = lz4RawCs ? dec(blkOut, sizeof(blkOut), lz4RawComp, lz4RawCs, NULL, 0x101) : 0;
        size_t lz4RawOut1 = lz4RawCs ? dec(blkOut, 1, lz4RawComp, lz4RawCs, NULL, 0x101) : 0;
        uint8_t badLz4Raw[8] = { 0xf0, 0xff, 0xff, 0xff, 'X', 0x01, 0x00, 0x00 };
        size_t lz4RawBad = dec(blkOut, 16, badLz4Raw, sizeof(badLz4Raw), NULL, 0x101);

        // 27.2.1 Brotli (COMPRESSION_BROTLI = 0xB02) round-trip + small dstSize + malformed stream bounds
        uint8_t brotliComp[8192] = {0};
        size_t brotliCs = enc(brotliComp, sizeof(brotliComp), blkSrc, sizeof(blkSrc), NULL, 0xB02);
        size_t brotliRt = brotliCs ? dec(blkOut, sizeof(blkOut), brotliComp, brotliCs, NULL, 0xB02) : 0;
        size_t brotliOut1 = brotliCs ? dec(blkOut, 1, brotliComp, brotliCs, NULL, 0xB02) : 0;
        size_t brotliOut15 = brotliCs ? dec(blkOut, 15, brotliComp, brotliCs, NULL, 0xB02) : 0;
        uint8_t badBrotli[12] = { 0x1b, 0xff, 0xff, 0xff, 0xff, 0x7f, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00 };
        size_t brotliBad = dec(blkOut, 64, badBrotli, sizeof(badBrotli), NULL, 0xB02);

        [report appendFormat:@"  27.2.1 bounds(BLOCK_SWITCH/lz4raw/brotli): lzfse(enc=%zu,rt=%zu,o1=%zu,o15=%zu,mut=%zu) lz4raw(enc=%zu,rt=%zu,o1=%zu,bad=%zu) brotli(enc=%zu,rt=%zu,o1=%zu,o15=%zu,bad=%zu)\n",
         lzfseCs, lzfseRt, lzfseOut1, lzfseOut15, lzfseMut, lz4RawCs, lz4RawRt, lz4RawOut1, lz4RawBad,
         brotliCs, brotliRt, brotliOut1, brotliOut15, brotliBad];
    } else {
        [report appendString:@"  libcompression symbols unavailable\n"];
    }

    [report appendString:@"\n--- Phase 2: IOHIDEventService Fast-Path Sweep (ucType 0..4) ---\n"];
    [report appendFormat:@"  sandbox_check IOHIDEventServiceFastPathUserClient -> %d\n",
     KPSandboxCheckSoft("iokit-open-user-client", 4, "IOHIDEventServiceFastPathUserClient")];
    const KPIOKitAPI *io = KPGetIOKitAPI();
    if (io->ready) {
        CFMutableDictionaryRef match = io->matching("IOHIDEventService");
        kp_io_service_t svc = match ? io->getMatchingService(0, match) : 0;
        if (svc) {
            NSString *svcCls = KPCopyIOObjectClassName(io, svc);
            [report appendFormat:@"  IOHIDEventService svcCls=%@\n", svcCls ?: @"<none>"];
            for (uint32_t t = 0; t <= 4; t++) {
                kp_io_connect_t conn = 0;
                kern_return_t kr = io->serviceOpen(svc, mach_task_self(), t, &conn);
                if (kr == KERN_SUCCESS && conn != 0) {
                    NSString *ucCls = KPCopyIOObjectClassName(io, conn);
                    [report appendFormat:@"    type=%u OPEN_OK conn=0x%x uc=%@\n", t, conn, ucCls ?: @"<none>"];
                    io->serviceClose(conn);
                } else {
                    [report appendFormat:@"    type=%u kr=0x%x\n", t, kr];
                }
            }
            io->objectRelease(svc);
        } else {
            [report appendString:@"  IOHIDEventService NOT_FOUND\n"];
        }
    }

    [report appendString:@"\n--- Phase 3: Audio Session & Codec Surface ---\n"];
    AVAudioSession *session = [AVAudioSession sharedInstance];
    [report appendFormat:@"  sampleRate=%.0f ioBufferDuration=%.4f inputAvailable=%d\n",
     session.sampleRate, session.IOBufferDuration, session.isInputAvailable];
    AudioStreamBasicDescription pcmDesc = {0};
    pcmDesc.mSampleRate = 48000.0;
    pcmDesc.mFormatID = kAudioFormatLinearPCM;
    pcmDesc.mFormatFlags = kAudioFormatFlagIsSignedInteger | kAudioFormatFlagIsPacked;
    pcmDesc.mBytesPerPacket = 4;
    pcmDesc.mFramesPerPacket = 1;
    pcmDesc.mBytesPerFrame = 4;
    pcmDesc.mChannelsPerFrame = 2;
    pcmDesc.mBitsPerChannel = 16;
    const AudioFormatID codecIds[] = { kAudioFormatAC3, kAudioFormatEnhancedAC3, kAudioFormatMPEG4AAC };
    const char *codecNames[] = { "AC3", "EAC3", "AAC" };
    NSMutableArray<NSString *> *codecHits = [NSMutableArray array];
    for (size_t ci = 0; ci < 3; ci++) {
        AudioStreamBasicDescription inDesc = {0};
        inDesc.mSampleRate = 48000.0;
        inDesc.mFormatID = codecIds[ci];
        inDesc.mChannelsPerFrame = 2;
        AudioConverterRef conv = NULL;
        OSStatus cst = AudioConverterNew(&inDesc, &pcmDesc, &conv);
        if (conv) AudioConverterDispose(conv);
        [codecHits addObject:[NSString stringWithFormat:@"%s=%d", codecNames[ci], (int)cst]];
    }
    [report appendFormat:@"  AudioConverterNew(->PCM): [%@]\n", [codecHits componentsJoinedByString:@","]];

    {
        AudioStreamBasicDescription ac3In = {0};
        ac3In.mSampleRate = 48000.0;
        ac3In.mFormatID = kAudioFormatAC3;
        ac3In.mChannelsPerFrame = 2;
        ac3In.mFramesPerPacket = 1536;
        AudioConverterRef ac3Conv = NULL;
        OSStatus ac3St = AudioConverterNew(&ac3In, &pcmDesc, &ac3Conv);
        OSStatus fillSt = -1;
        UInt32 outPkts = 0;
        if (ac3St == noErr && ac3Conv) {
            KPAC3FeedCtx feedCtx;
            memset(&feedCtx, 0, sizeof(feedCtx));
            feedCtx.frameBytes = sizeof(feedCtx.frame);
            // Valid 48 kHz 320 kbps stereo AC-3 silent frame (frmsizecod=0x1a -> 640 words = 1280 bytes)
            KPAC3BitWriter bw = { feedCtx.frame, sizeof(feedCtx.frame) - 2, 0 };
            KPAC3PutBits(&bw, 0x0b77U, 16); // syncword
            KPAC3PutBits(&bw, 0x0000U, 16); // crc1 placeholder
            KPAC3PutBits(&bw, 0U, 2);       // fscod=0 (48 kHz)
            KPAC3PutBits(&bw, 0x1aU, 6);    // frmsizecod=26 (640 words = 1280B)
            KPAC3PutBits(&bw, 8U, 5);       // bsid=8
            KPAC3PutBits(&bw, 0U, 3);       // bsmod=0
            KPAC3PutBits(&bw, 2U, 3);       // acmod=2 (2/0 L,R)
            KPAC3PutBits(&bw, 0U, 2);       // dsurmod=0
            KPAC3PutBits(&bw, 0U, 1);       // lfeon=0
            KPAC3PutBits(&bw, 16U, 5);      // dialnorm=16
            KPAC3PutBits(&bw, 0U, 1);       // compre=0
            KPAC3PutBits(&bw, 0U, 1);       // langcode=0
            KPAC3PutBits(&bw, 0U, 1);       // audprodie=0
            KPAC3PutBits(&bw, 0U, 1);       // copyrightb=0
            KPAC3PutBits(&bw, 1U, 1);       // origbs=1
            KPAC3PutBits(&bw, 0U, 1);       // timecod1e=0
            KPAC3PutBits(&bw, 0U, 1);       // timecod2e=0
            KPAC3PutBits(&bw, 0U, 1);       // addbsie=0
            for (int blk = 0; blk < 6; blk++) {
                KPAC3PutBits(&bw, 0U, 2);   // blksw[0..1]=0
                KPAC3PutBits(&bw, 3U, 2);   // dithflag[0..1]=1
                KPAC3PutBits(&bw, 0U, 1);   // dynrnge=0
                if (blk == 0) {
                    KPAC3PutBits(&bw, 1U, 1); // cplstre=1
                    KPAC3PutBits(&bw, 0U, 1); // cplinu=0
                    KPAC3PutBits(&bw, 1U, 1); // rematstr=1 (required for acmod=2, cplinu=0)
                    KPAC3PutBits(&bw, 0U, 4); // rematflg[0..3]=0
                    KPAC3PutBits(&bw, 1U, 2); // chexpstr[0]=D15
                    KPAC3PutBits(&bw, 1U, 2); // chexpstr[1]=D15
                    KPAC3PutBits(&bw, 0U, 6); // chbwcod[0]=0 (endmant=73)
                    KPAC3PutBits(&bw, 0U, 6); // chbwcod[1]=0 (endmant=73)
                    for (int ch = 0; ch < 2; ch++) {
                        KPAC3PutBits(&bw, 15U, 4); // dexps[0]=15
                        for (int g = 0; g < 24; g++) KPAC3PutBits(&bw, 62U, 7); // (0,0,0) delta
                        KPAC3PutBits(&bw, 0U, 2);  // gainrng after exponents
                    }
                    KPAC3PutBits(&bw, 1U, 1); // baie=1
                    KPAC3PutBits(&bw, 0U, 11); // sdcy/fdcy/sgain/dbpb/floor
                    KPAC3PutBits(&bw, 1U, 1); // snroffste=1
                    KPAC3PutBits(&bw, 0U, 20); // csnroffst=0, fsnroffst/fgaincod=0
                    KPAC3PutBits(&bw, 0U, 2); // deltbaie=0, skiple=0
                } else {
                    KPAC3PutBits(&bw, 0U, 1); // cplstre=0
                    KPAC3PutBits(&bw, 0U, 1); // rematstr=0
                    KPAC3PutBits(&bw, 0U, 4); // chexpstr[0..1]=EXP_REUSE
                    KPAC3PutBits(&bw, 0U, 4); // baie=0, snroffste=0, deltbaie=0, skiple=0
                }
            }
            // CRC1 prefix covers 5/8 of 640 words = 400 words (bytes 2..799 == 0); CRC2 covers bytes 800..1277
            uint16_t crc1 = KPAC3Crc1Prefix(&feedCtx.frame[4], 800 - 4);
            feedCtx.frame[2] = (uint8_t)(crc1 >> 8);
            feedCtx.frame[3] = (uint8_t)(crc1 & 0xff);
            uint16_t crc2 = KPAC3Crc16(&feedCtx.frame[800], sizeof(feedCtx.frame) - 800 - 2);
            feedCtx.frame[sizeof(feedCtx.frame) - 2] = (uint8_t)(crc2 >> 8);
            feedCtx.frame[sizeof(feedCtx.frame) - 1] = (uint8_t)(crc2 & 0xff);
            uint8_t outPcm[1536 * 4] = {0};
            AudioBufferList abl;
            abl.mNumberBuffers = 1;
            abl.mBuffers[0].mNumberChannels = 2;
            abl.mBuffers[0].mDataByteSize = sizeof(outPcm);
            abl.mBuffers[0].mData = outPcm;
            outPkts = 1536;
            fillSt = AudioConverterFillComplexBuffer(ac3Conv, KPAC3InputDataProc, &feedCtx, &outPkts, &abl, NULL);
            AudioConverterDispose(ac3Conv);
        }
        [report appendFormat:@"  AudioConverterAC3(fill): new=%d fill=%d outPkts=%u\n", (int)ac3St, (int)fillSt, (unsigned)outPkts];
    }

    // CoreGraphics PDF Type 5 shading range_dimension vs ColorSpace components boundary check (27.0.1 vs 27.2 CG-SEC-187882049)
    {
        NSData *(^buildType5Pdf)(BOOL) = ^NSData *(BOOL mismatch) {
            NSMutableData *pdf = [NSMutableData data];
            [pdf appendData:[@"%PDF-1.4\n" dataUsingEncoding:NSASCIIStringEncoding]];
            NSMutableArray<NSNumber *> *offsets = [NSMutableArray array];
            void (^addObj)(NSData *) = ^(NSData *body) {
                [offsets addObject:@(pdf.length)];
                [pdf appendData:body];
            };
            addObj([@"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n" dataUsingEncoding:NSASCIIStringEncoding]);
            addObj([@"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n" dataUsingEncoding:NSASCIIStringEncoding]);
            addObj([@"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 16 16] /Resources << /Shading << /Sh1 5 0 R >> >> /Contents 4 0 R >>\nendobj\n" dataUsingEncoding:NSASCIIStringEncoding]);
            const char *cStr = "/Sh1 sh\n";
            NSString *cHdr = [NSString stringWithFormat:@"4 0 obj\n<< /Length %zu >>\nstream\n%sendstream\nendobj\n", strlen(cStr), cStr];
            addObj([cHdr dataUsingEncoding:NSASCIIStringEncoding]);
            uint8_t mesh[12] = { 0, 0, 0,  255, 0, 128,  0, 255, 128,  255, 255, 255 };
            NSMutableData *shObj = [NSMutableData data];
            NSString *fnRef = mismatch ? @"[6 0 R 7 0 R]" : @"6 0 R";
            NSString *shHdr = [NSString stringWithFormat:@"5 0 obj\n<< /ShadingType 5 /ColorSpace /DeviceGray /BitsPerCoordinate 8 /BitsPerComponent 8 /VerticesPerRow 2 /Decode [0 16 0 16 0 1] /Function %@ /Length %zu >>\nstream\n", fnRef, sizeof(mesh)];
            [shObj appendData:[shHdr dataUsingEncoding:NSASCIIStringEncoding]];
            [shObj appendBytes:mesh length:sizeof(mesh)];
            [shObj appendData:[@"\nendstream\nendobj\n" dataUsingEncoding:NSASCIIStringEncoding]];
            addObj(shObj);
            addObj([@"6 0 obj\n<< /FunctionType 2 /Domain [0 1] /C0 [0] /C1 [1] /N 1 >>\nendobj\n" dataUsingEncoding:NSASCIIStringEncoding]);
            if (mismatch) {
                addObj([@"7 0 obj\n<< /FunctionType 2 /Domain [0 1] /C0 [0] /C1 [1] /N 1 >>\nendobj\n" dataUsingEncoding:NSASCIIStringEncoding]);
            }
            NSUInteger xrefOff = pdf.length;
            NSMutableString *xref = [NSMutableString stringWithFormat:@"xref\n0 %lu\n0000000000 65535 f \n", (unsigned long)(offsets.count + 1)];
            for (NSNumber *off in offsets) {
                [xref appendFormat:@"%010lu 00000 n \n", (unsigned long)off.unsignedIntegerValue];
            }
            [xref appendFormat:@"trailer\n<< /Size %lu /Root 1 0 R >>\nstartxref\n%lu\n%%%%EOF\n",
             (unsigned long)(offsets.count + 1), (unsigned long)xrefOff];
            [pdf appendData:[xref dataUsingEncoding:NSASCIIStringEncoding]];
            return pdf;
        };
        void (^renderType5)(NSData *, size_t *, int *, uint32_t *) = ^(NSData *pdfData, size_t *outPages, int *outNonZero, uint32_t *outFirstPx) {
            *outPages = 0; *outNonZero = 0; *outFirstPx = 0;
            if (!pdfData) return;
            CGDataProviderRef prov = CGDataProviderCreateWithCFData((__bridge CFDataRef)pdfData);
            if (!prov) return;
            CGPDFDocumentRef doc = CGPDFDocumentCreateWithProvider(prov);
            if (doc) {
                *outPages = CGPDFDocumentGetNumberOfPages(doc);
                CGPDFPageRef page = (*outPages >= 1) ? CGPDFDocumentGetPage(doc, 1) : NULL;
                if (page) {
                    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
                    uint8_t px[16 * 16 * 4] = {0};
                    CGContextRef ctx = CGBitmapContextCreate(px, 16, 16, 8, 16 * 4, cs,
                                                             kCGImageAlphaPremultipliedLast | kCGBitmapByteOrder32Big);
                    if (ctx) {
                        CGContextDrawPDFPage(ctx, page);
                        for (size_t pi = 0; pi < sizeof(px); pi += 4) {
                            if (px[pi] || px[pi + 1] || px[pi + 2] || px[pi + 3]) (*outNonZero)++;
                        }
                        memcpy(outFirstPx, px, 4);
                        CGContextRelease(ctx);
                    }
                    if (cs) CGColorSpaceRelease(cs);
                }
                CGPDFDocumentRelease(doc);
            }
            CGDataProviderRelease(prov);
        };
        size_t ctrlPages = 0, misPages = 0;
        int ctrlNz = 0, misNz = 0;
        uint32_t ctrlPx0 = 0, misPx0 = 0;
        renderType5(buildType5Pdf(NO), &ctrlPages, &ctrlNz, &ctrlPx0);
        renderType5(buildType5Pdf(YES), &misPages, &misNz, &misPx0);
        [report appendFormat:@"  CGPDFShadingType5: ctrl=(p=%zu,nz=%d,px0=0x%08x) mismatch=(p=%zu,nz=%d,px0=0x%08x)\n",
         ctrlPages, ctrlNz, ctrlPx0, misPages, misNz, misPx0];
    }

    // CoreGraphics PDF large-matrix glyph rasterization clamp check (26.7.1 aa_double_to_fixed baseline on 27.0.1)
    {
        NSMutableData *gpdf = [NSMutableData data];
        [gpdf appendData:[@"%PDF-1.4\n" dataUsingEncoding:NSASCIIStringEncoding]];
        NSMutableArray<NSNumber *> *goff = [NSMutableArray array];
        void (^addGObj)(NSString *) = ^(NSString *s) {
            [goff addObject:@(gpdf.length)];
            [gpdf appendData:[s dataUsingEncoding:NSASCIIStringEncoding]];
        };
        addGObj(@"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        addGObj(@"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
        addGObj(@"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 64 64] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>\nendobj\n");
        const char *gStream = "BT /F1 1 Tf 1000000 0 0 1000000 -500000 -500000 Tm (A) Tj ET\n";
        addGObj([NSString stringWithFormat:@"4 0 obj\n<< /Length %zu >>\nstream\n%sendstream\nendobj\n", strlen(gStream), gStream]);
        addGObj(@"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n");
        NSUInteger gXrefOff = gpdf.length;
        NSMutableString *gXref = [NSMutableString stringWithFormat:@"xref\n0 %lu\n0000000000 65535 f \n", (unsigned long)(goff.count + 1)];
        for (NSNumber *off in goff) {
            [gXref appendFormat:@"%010lu 00000 n \n", (unsigned long)off.unsignedIntegerValue];
        }
        [gXref appendFormat:@"trailer\n<< /Size %lu /Root 1 0 R >>\nstartxref\n%lu\n%%%%EOF\n",
         (unsigned long)(goff.count + 1), (unsigned long)gXrefOff];
        [gpdf appendData:[gXref dataUsingEncoding:NSASCIIStringEncoding]];

        size_t gPages = 0;
        int gNz = 0;
        CGDataProviderRef gProv = CGDataProviderCreateWithCFData((__bridge CFDataRef)gpdf);
        if (gProv) {
            CGPDFDocumentRef gDoc = CGPDFDocumentCreateWithProvider(gProv);
            if (gDoc) {
                gPages = CGPDFDocumentGetNumberOfPages(gDoc);
                CGPDFPageRef gPage = (gPages >= 1) ? CGPDFDocumentGetPage(gDoc, 1) : NULL;
                if (gPage) {
                    CGColorSpaceRef gCs = CGColorSpaceCreateDeviceGray();
                    uint8_t gPx[64 * 64] = {0};
                    CGContextRef gCtx = CGBitmapContextCreate(gPx, 64, 64, 8, 64, gCs, kCGImageAlphaNone);
                    if (gCtx) {
                        CGContextDrawPDFPage(gCtx, gPage);
                        for (size_t gi = 0; gi < sizeof(gPx); gi++) {
                            if (gPx[gi]) gNz++;
                        }
                        CGContextRelease(gCtx);
                    }
                    if (gCs) CGColorSpaceRelease(gCs);
                }
                CGPDFDocumentRelease(gDoc);
            }
            CGDataProviderRelease(gProv);
        }
        [report appendFormat:@"  CGPDFGlyphClamp(1e6): p=%zu nz=%d\n", gPages, gNz];
    }

    [report appendString:@"\n--- Phase 4: VideoToolbox / AppleAVE2 / AppleAVD Boundary ---\n"];
    {
        typedef struct { int64_t value; int32_t timescale; uint32_t flags; int64_t epoch; } KPCMTime;
        typedef struct { KPCMTime duration; KPCMTime presentationTimeStamp; KPCMTime decodeTimeStamp; } KPCMSampleTimingInfo;
        typedef struct { void (*outputCallback)(void *, void *, OSStatus, uint32_t, CFTypeRef, KPCMTime, KPCMTime); void *outputCallbackRefCon; } KPVTDecompCallbackRecord;

        void *vtH = dlopen("/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox", RTLD_LAZY);
        void *cmH = dlopen("/System/Library/Frameworks/CoreMedia.framework/CoreMedia", RTLD_LAZY);
        void *cvH = dlopen("/System/Library/Frameworks/CoreVideo.framework/CoreVideo", RTLD_LAZY);

        typedef OSStatus (*KPVTCompCreateFn)(CFAllocatorRef, int32_t, int32_t, uint32_t, CFDictionaryRef, CFDictionaryRef, CFAllocatorRef, void *, void *, CFTypeRef *);
        typedef OSStatus (*KPVTCompPrepareFn)(CFTypeRef);
        typedef OSStatus (*KPVTCompEncodeFn)(CFTypeRef, CFTypeRef, KPCMTime, KPCMTime, CFDictionaryRef, void *, uint32_t *);
        typedef OSStatus (*KPVTCompCompleteFn)(CFTypeRef, KPCMTime);
        typedef void (*KPVTCompInvFn)(CFTypeRef);
        typedef OSStatus (*KPVTSessSetPropFn)(CFTypeRef, CFStringRef, CFTypeRef);
        typedef OSStatus (*KPCVPixelCreateFn)(CFAllocatorRef, size_t, size_t, uint32_t, CFDictionaryRef, CFTypeRef *);
        typedef OSStatus (*KPCMH264FmtCreateFn)(CFAllocatorRef, size_t, const uint8_t * const *, const size_t *, int, CFTypeRef *);
        typedef CFTypeRef (*KPCMSampleGetFmtFn)(CFTypeRef);
        typedef CFTypeRef (*KPCMSampleGetDataFn)(CFTypeRef);
        typedef OSStatus (*KPCMBlockCopyBytesFn)(CFTypeRef, size_t, size_t, void *);
        typedef size_t (*KPCMBlockGetLenFn)(CFTypeRef);
        typedef OSStatus (*KPVTDecompCreateFn)(CFAllocatorRef, CFTypeRef, CFDictionaryRef, CFDictionaryRef, const KPVTDecompCallbackRecord *, CFTypeRef *);
        typedef OSStatus (*KPVTDecompDecodeFn)(CFTypeRef, CFTypeRef, uint32_t, void *, uint32_t *);
        typedef OSStatus (*KPVTDecompWaitFn)(CFTypeRef);
        typedef void (*KPVTDecompInvFn)(CFTypeRef);
        typedef OSStatus (*KPCMBlockCreateFn)(CFAllocatorRef, void *, size_t, CFAllocatorRef, const void *, size_t, size_t, uint32_t, CFTypeRef *);
        typedef OSStatus (*KPCMSampleCreateFn)(CFAllocatorRef, CFTypeRef, Boolean, void *, void *, CFTypeRef, size_t, size_t, const KPCMSampleTimingInfo *, size_t, const size_t *, CFTypeRef *);

        KPVTCompCreateFn fnCompCreate = vtH ? (KPVTCompCreateFn)dlsym(vtH, "VTCompressionSessionCreate") : NULL;
        KPVTCompPrepareFn fnCompPrepare = vtH ? (KPVTCompPrepareFn)dlsym(vtH, "VTCompressionSessionPrepareToEncodeFrames") : NULL;
        KPVTCompEncodeFn fnCompEncode = vtH ? (KPVTCompEncodeFn)dlsym(vtH, "VTCompressionSessionEncodeFrame") : NULL;
        KPVTCompCompleteFn fnCompComplete = vtH ? (KPVTCompCompleteFn)dlsym(vtH, "VTCompressionSessionCompleteFrames") : NULL;
        KPVTCompInvFn fnCompInv = vtH ? (KPVTCompInvFn)dlsym(vtH, "VTCompressionSessionInvalidate") : NULL;
        KPVTSessSetPropFn fnSetProp = vtH ? (KPVTSessSetPropFn)dlsym(vtH, "VTSessionSetProperty") : NULL;
        KPCVPixelCreateFn fnPixCreate = cvH ? (KPCVPixelCreateFn)dlsym(cvH, "CVPixelBufferCreate") : NULL;
        KPCMH264FmtCreateFn fnH264Fmt = cmH ? (KPCMH264FmtCreateFn)dlsym(cmH, "CMVideoFormatDescriptionCreateFromH264ParameterSets") : NULL;
        KPCMSampleGetFmtFn fnSmpGetFmt = cmH ? (KPCMSampleGetFmtFn)dlsym(cmH, "CMSampleBufferGetFormatDescription") : NULL;
        KPCMSampleGetDataFn fnSmpGetData = cmH ? (KPCMSampleGetDataFn)dlsym(cmH, "CMSampleBufferGetDataBuffer") : NULL;
        KPCMBlockCopyBytesFn fnBlkCopy = cmH ? (KPCMBlockCopyBytesFn)dlsym(cmH, "CMBlockBufferCopyDataBytes") : NULL;
        KPCMBlockGetLenFn fnBlkLen = cmH ? (KPCMBlockGetLenFn)dlsym(cmH, "CMBlockBufferGetDataLength") : NULL;
        KPVTDecompCreateFn fnDecCreate = vtH ? (KPVTDecompCreateFn)dlsym(vtH, "VTDecompressionSessionCreate") : NULL;
        KPVTDecompDecodeFn fnDecDecode = vtH ? (KPVTDecompDecodeFn)dlsym(vtH, "VTDecompressionSessionDecodeFrame") : NULL;
        KPVTDecompWaitFn fnDecWait = vtH ? (KPVTDecompWaitFn)dlsym(vtH, "VTDecompressionSessionWaitForAsynchronousFrames") : NULL;
        KPVTDecompInvFn fnDecInv = vtH ? (KPVTDecompInvFn)dlsym(vtH, "VTDecompressionSessionInvalidate") : NULL;
        KPCMBlockCreateFn fnBlkCreate = cmH ? (KPCMBlockCreateFn)dlsym(cmH, "CMBlockBufferCreateWithMemoryBlock") : NULL;
        KPCMSampleCreateFn fnSmpCreate = cmH ? (KPCMSampleCreateFn)dlsym(cmH, "CMSampleBufferCreateReady") : NULL;

        // AppleAVE2 bounds: nominal 64x64 encode + output capture + property/geometry/10-bit/DPB checks
        OSStatus c64 = -1, cHevc = -1, c16k = -1, c65k = -1, c16 = -1, c65 = -1, encSt = -1, compSt = -1, hevcEncSt = -1, x420St = -1;
        OSStatus propSt = -1;
        uint32_t encFlags = 0;
        size_t capAvcBytes = 0, capHevcBytes = 0;
        KPVTEncCapCtx avcCap = {0}, hevcCap = {0};
        CFTypeRef cs64 = NULL;
        if (fnCompCreate) {
            c64 = fnCompCreate(kCFAllocatorDefault, 64, 64, 'avc1', NULL, NULL, kCFAllocatorDefault, (void *)KPVTEncOutputCB, &avcCap, &cs64);
            if (cs64 && fnSetProp) {
                OSStatus p1 = fnSetProp(cs64, CFSTR("AllowTemporalCompression"), kCFBooleanFalse);
                OSStatus p2 = fnSetProp(cs64, CFSTR("MaxFrameDelayCount"), (__bridge CFTypeRef)@16);
                OSStatus p3 = fnSetProp(cs64, CFSTR("RealTime"), kCFBooleanTrue);
                propSt = (p1 == noErr && p2 == noErr && p3 == noErr) ? noErr : (p1 ?: (p2 ?: p3));
            }
            if (cs64 && fnCompEncode && fnPixCreate) {
                CFTypeRef pb = NULL;
                OSStatus pbSt = fnPixCreate(kCFAllocatorDefault, 64, 64, '420v',
                                            (__bridge CFDictionaryRef)@{ @"IOSurfaceProperties": @{} }, &pb);
                if (pbSt == noErr && pb) {
                    KPCMTime pts = { 0, 30, 1, 0 };
                    KPCMTime dur = { 1, 30, 1, 0 };
                    encSt = fnCompEncode(cs64, pb, pts, dur, NULL, NULL, &encFlags);
                    if (fnCompComplete) {
                        KPCMTime invTime = { 0, 0, 0, 0 };
                        compSt = fnCompComplete(cs64, invTime);
                    }
                    CFRelease(pb);
                }
            }
            if (avcCap.capturedSample && fnSmpGetFmt) {
                CFTypeRef fmt = fnSmpGetFmt(avcCap.capturedSample);
                if (fmt) avcCap.capturedFmt = CFRetain(fmt);
                if (fnSmpGetData && fnBlkLen) {
                    CFTypeRef db = fnSmpGetData(avcCap.capturedSample);
                    if (db) capAvcBytes = fnBlkLen(db);
                }
            }
            if (cs64) {
                if (fnCompInv) fnCompInv(cs64);
                CFRelease(cs64);
            }
            CFTypeRef csHevc = NULL;
            cHevc = fnCompCreate(kCFAllocatorDefault, 64, 64, 'hvc1', NULL, NULL, kCFAllocatorDefault, (void *)KPVTEncOutputCB, &hevcCap, &csHevc);
            if (csHevc && fnCompEncode && fnPixCreate) {
                CFTypeRef pbH = NULL;
                if (fnPixCreate(kCFAllocatorDefault, 64, 64, '420v', (__bridge CFDictionaryRef)@{ @"IOSurfaceProperties": @{} }, &pbH) == noErr && pbH) {
                    KPCMTime pts = { 0, 30, 1, 0 }, dur = { 1, 30, 1, 0 }, invT = { 0, 0, 0, 0 };
                    hevcEncSt = fnCompEncode(csHevc, pbH, pts, dur, NULL, NULL, NULL);
                    if (fnCompComplete) fnCompComplete(csHevc, invT);
                    CFRelease(pbH);
                }
                CFTypeRef pb10 = NULL;
                if (fnPixCreate(kCFAllocatorDefault, 64, 64, 'x420', (__bridge CFDictionaryRef)@{ @"IOSurfaceProperties": @{} }, &pb10) == noErr && pb10) {
                    KPCMTime pts = { 1, 30, 1, 0 }, dur = { 1, 30, 1, 0 }, invT = { 0, 0, 0, 0 };
                    x420St = fnCompEncode(csHevc, pb10, pts, dur, NULL, NULL, NULL);
                    if (fnCompComplete) fnCompComplete(csHevc, invT);
                    CFRelease(pb10);
                }
            }
            if (hevcCap.capturedSample && fnSmpGetFmt) {
                CFTypeRef fmt = fnSmpGetFmt(hevcCap.capturedSample);
                if (fmt) hevcCap.capturedFmt = CFRetain(fmt);
                if (fnSmpGetData && fnBlkLen) {
                    CFTypeRef db = fnSmpGetData(hevcCap.capturedSample);
                    if (db) capHevcBytes = fnBlkLen(db);
                }
            }
            if (csHevc) { if (fnCompInv) fnCompInv(csHevc); CFRelease(csHevc); }
            CFTypeRef csTmp = NULL;
            c16 = fnCompCreate(kCFAllocatorDefault, 16, 16, 'avc1', NULL, NULL, kCFAllocatorDefault, NULL, NULL, &csTmp);
            if (csTmp) { if (fnCompInv) fnCompInv(csTmp); CFRelease(csTmp); csTmp = NULL; }
            c65 = fnCompCreate(kCFAllocatorDefault, 65, 65, 'avc1', NULL, NULL, kCFAllocatorDefault, NULL, NULL, &csTmp);
            if (csTmp) { if (fnCompInv) fnCompInv(csTmp); CFRelease(csTmp); csTmp = NULL; }
            c16k = fnCompCreate(kCFAllocatorDefault, 16384, 16384, 'avc1', NULL, NULL, kCFAllocatorDefault, NULL, NULL, &csTmp);
            if (csTmp) { if (fnCompInv) fnCompInv(csTmp); CFRelease(csTmp); csTmp = NULL; }
            c65k = fnCompCreate(kCFAllocatorDefault, 65535, 65535, 'avc1', NULL, NULL, kCFAllocatorDefault, NULL, NULL, &csTmp);
            if (csTmp) { if (fnCompInv) fnCompInv(csTmp); CFRelease(csTmp); csTmp = NULL; }
            // 27.3b2 AppleAVE2 DPB/MCTFOutput overflow + prior stop not drained / temporal layer bounds
            OSStatus c4k = fnCompCreate(kCFAllocatorDefault, 4096, 4096, 'hvc1', NULL, NULL, kCFAllocatorDefault, NULL, NULL, &csTmp);
            OSStatus c4kEnc = -1;
            if (c4k == noErr && csTmp && fnCompEncode && fnPixCreate) {
                if (fnSetProp) {
                    fnSetProp(csTmp, CFSTR("AllowTemporalCompression"), kCFBooleanTrue);
                    fnSetProp(csTmp, CFSTR("MaxFrameDelayCount"), (__bridge CFTypeRef)@16);
                    fnSetProp(csTmp, CFSTR("MaxKeyFrameInterval"), (__bridge CFTypeRef)@8);
                }
                CFTypeRef pb4k = NULL;
                if (fnPixCreate(kCFAllocatorDefault, 4096, 4096, '420v', (__bridge CFDictionaryRef)@{ @"IOSurfaceProperties": @{} }, &pb4k) == noErr && pb4k) {
                    KPCMTime pts = { 0, 30, 1, 0 }, dur = { 1, 30, 1, 0 }, invT = { 0, 0, 0, 0 };
                    c4kEnc = fnCompEncode(csTmp, pb4k, pts, dur, NULL, NULL, NULL);
                    if (fnCompComplete) fnCompComplete(csTmp, invT);
                    CFRelease(pb4k);
                }
            }
            if (csTmp) { if (fnCompInv) fnCompInv(csTmp); CFRelease(csTmp); csTmp = NULL; }
            OSStatus c8kW = fnCompCreate(kCFAllocatorDefault, 8192, 16, 'avc1', NULL, NULL, kCFAllocatorDefault, NULL, NULL, &csTmp);
            OSStatus c8kWEnc = -1;
            if (c8kW == noErr && csTmp && fnCompEncode && fnPixCreate) {
                CFTypeRef pb8w = NULL;
                if (fnPixCreate(kCFAllocatorDefault, 8192, 16, '420v', (__bridge CFDictionaryRef)@{ @"IOSurfaceProperties": @{} }, &pb8w) == noErr && pb8w) {
                    KPCMTime pts = { 0, 30, 1, 0 }, dur = { 1, 30, 1, 0 }, invT = { 0, 0, 0, 0 };
                    c8kWEnc = fnCompEncode(csTmp, pb8w, pts, dur, NULL, NULL, NULL);
                    if (fnCompComplete) fnCompComplete(csTmp, invT);
                    CFRelease(pb8w);
                }
            }
            if (csTmp) { if (fnCompInv) fnCompInv(csTmp); CFRelease(csTmp); csTmp = NULL; }
            OSStatus c8kH = fnCompCreate(kCFAllocatorDefault, 16, 8192, 'avc1', NULL, NULL, kCFAllocatorDefault, NULL, NULL, &csTmp);
            if (csTmp) { if (fnCompInv) fnCompInv(csTmp); CFRelease(csTmp); csTmp = NULL; }
            OSStatus undrainEnc = -1;
            CFTypeRef csDrain = NULL;
            OSStatus cDrain = fnCompCreate(kCFAllocatorDefault, 256, 256, 'avc1', NULL, NULL, kCFAllocatorDefault, NULL, NULL, &csDrain);
            if (cDrain == noErr && csDrain && fnCompEncode && fnPixCreate) {
                if (fnSetProp) {
                    fnSetProp(csDrain, CFSTR("AllowTemporalCompression"), kCFBooleanTrue);
                    fnSetProp(csDrain, CFSTR("BaseLayerFrameRateFraction"), (__bridge CFTypeRef)@0.5);
                }
                CFTypeRef pbD = NULL;
                if (fnPixCreate(kCFAllocatorDefault, 256, 256, '420v', (__bridge CFDictionaryRef)@{ @"IOSurfaceProperties": @{} }, &pbD) == noErr && pbD) {
                    for (int fi = 0; fi < 3; fi++) {
                        KPCMTime pts = { fi, 30, 1, 0 }, dur = { 1, 30, 1, 0 };
                        undrainEnc = fnCompEncode(csDrain, pbD, pts, dur, NULL, NULL, NULL);
                    }
                    CFRelease(pbD);
                }
                if (fnCompInv) fnCompInv(csDrain);
                CFRelease(csDrain);
            }
            // 27.3b2 AppleAVE2 x420 10-bit 4096x4096 + non-contiguous PTS / frame-number bounds
            OSStatus c4k10 = fnCompCreate(kCFAllocatorDefault, 4096, 4096, 'hvc1', NULL, NULL, kCFAllocatorDefault, NULL, NULL, &csTmp);
            OSStatus c4k10Enc = -1, cNonContig = -1;
            if (c4k10 == noErr && csTmp && fnCompEncode && fnPixCreate) {
                if (fnSetProp) {
                    fnSetProp(csTmp, CFSTR("RealTime"), kCFBooleanFalse);
                    fnSetProp(csTmp, CFSTR("AllowTemporalCompression"), kCFBooleanTrue);
                    fnSetProp(csTmp, CFSTR("MaxFrameDelayCount"), (__bridge CFTypeRef)@32);
                }
                CFTypeRef pb10k = NULL;
                if (fnPixCreate(kCFAllocatorDefault, 4096, 4096, 'x420', (__bridge CFDictionaryRef)@{ @"IOSurfaceProperties": @{} }, &pb10k) == noErr && pb10k) {
                    KPCMTime p0 = { 0, 30, 1, 0 }, pBad = { 100000, 30, 1, 0 }, dur = { 1, 30, 1, 0 }, invT = { 0, 0, 0, 0 };
                    c4k10Enc = fnCompEncode(csTmp, pb10k, p0, dur, NULL, NULL, NULL);
                    cNonContig = fnCompEncode(csTmp, pb10k, pBad, dur, NULL, NULL, NULL);
                    if (fnCompComplete) fnCompComplete(csTmp, invT);
                    CFRelease(pb10k);
                }
            }
            if (csTmp) { if (fnCompInv) fnCompInv(csTmp); CFRelease(csTmp); csTmp = NULL; }
            [report appendFormat:@"  AVE2 27.3b2: 4k=(%d,enc=%d) 8kW=(%d,enc=%d) 8kH=%d undrain=(%d,enc=%d) x420_4k=(%d,%d,nc=%d)\n",
             (int)c4k, (int)c4kEnc, (int)c8kW, (int)c8kWEnc, (int)c8kH, (int)cDrain, (int)undrainEnc,
             (int)c4k10, (int)c4k10Enc, (int)cNonContig];

            // 27.3b1->b2 AppleAVE2 DPB/MCTFOutput overflow + AppleAVE2Driver ucType 0..8 sweep
            NSMutableArray<NSString *> *aveUcHits = [NSMutableArray array];
            const KPIOKitAPI *aveIo = KPGetIOKitAPI();
            if (aveIo && aveIo->ready) {
                CFMutableDictionaryRef aveMatch = aveIo->matching("AppleAVE2Driver");
                kp_io_service_t aveSvc = aveMatch ? aveIo->getMatchingService(0, aveMatch) : 0;
                if (aveSvc) {
                    for (uint32_t ut = 0; ut <= 8; ut++) {
                        kp_io_connect_t aveConn = 0;
                        kern_return_t aKr = aveIo->serviceOpen(aveSvc, mach_task_self(), ut, &aveConn);
                        [aveUcHits addObject:[NSString stringWithFormat:@"t%u=0x%x", ut, (unsigned)aKr]];
                        if (aKr == KERN_SUCCESS && aveConn) aveIo->serviceClose(aveConn);
                    }
                    aveIo->objectRelease(aveSvc);
                } else {
                    [aveUcHits addObject:@"nf"];
                }
            }
            struct KPAveGeom { const char *tag; int32_t w, h; uint32_t codec; int delay; };
            static const struct KPAveGeom aveCases[6] = {
                { "hevc_32k",   32768, 32768, 'hvc1', 16 },
                { "hevc_65x32", 65536, 32768, 'hvc1', 16 },
                { "hevc_16x65", 16384, 65536, 'hvc1', 32 },
                { "avc_32k",    32768, 32768, 'avc1', 16 },
                { "hevc_16x8",  16384,  8192, 'hvc1', 32 },
                { "hevc_8x4",    8192,  4320, 'hvc1', 32 }
            };
            NSMutableArray<NSString *> *aveOvHits = [NSMutableArray array];
            for (size_t ai = 0; ai < 6; ai++) {
                CFTypeRef csOv = NULL;
                OSStatus ovSt = fnCompCreate(kCFAllocatorDefault, aveCases[ai].w, aveCases[ai].h, aveCases[ai].codec,
                                             NULL, NULL, kCFAllocatorDefault, NULL, NULL, &csOv);
                OSStatus ovProp = -1, ovPrep = -1, ovEnc = -1;
                if (ovSt == noErr && csOv) {
                    if (fnSetProp) {
                        ovProp = fnSetProp(csOv, CFSTR("AllowTemporalCompression"), kCFBooleanTrue);
                        fnSetProp(csOv, CFSTR("AllowFrameReordering"), kCFBooleanTrue);
                        fnSetProp(csOv, CFSTR("RealTime"), kCFBooleanFalse);
                        fnSetProp(csOv, CFSTR("MaxFrameDelayCount"), (__bridge CFTypeRef)@(aveCases[ai].delay));
                    }
                    if (fnCompPrepare) {
                        ovPrep = fnCompPrepare(csOv);
                    }
                    if ((ai == 4 || ai == 5) && fnCompEncode && fnPixCreate) {
                        CFTypeRef pbOv = NULL;
                        if (fnPixCreate(kCFAllocatorDefault, (size_t)aveCases[ai].w, (size_t)aveCases[ai].h, '420v',
                                        (__bridge CFDictionaryRef)@{ @"IOSurfaceProperties": @{} }, &pbOv) == noErr && pbOv) {
                            KPCMTime p0 = { 0, 30, 1, 0 }, dur = { 1, 30, 1, 0 }, invT = { 0, 0, 0, 0 };
                            ovEnc = fnCompEncode(csOv, pbOv, p0, dur, NULL, NULL, NULL);
                            if (ai == 5 && fnCompComplete) fnCompComplete(csOv, invT);
                            CFRelease(pbOv);
                        }
                    }
                    if (fnCompInv) fnCompInv(csOv);
                    CFRelease(csOv);
                }
                [aveOvHits addObject:[NSString stringWithFormat:@"%s=(c=%d,p=%d,pr=%d,e=%d)",
                                      aveCases[ai].tag, (int)ovSt, (int)ovProp, (int)ovPrep, (int)ovEnc]];
            }
            [report appendFormat:@"  AVE2 27.3b2 ov: uc=[%@] sess=[%@]\n",
             [aveUcHits componentsJoinedByString:@","],
             [aveOvHits componentsJoinedByString:@","]];
        }

        // AppleAVD bounds: feed real AVE2-captured CMFormatDescriptionRef + IDR, short slice, oversized AVCC NAL len, cross-codec & multi-slice (27.3b2 validateFields)
        OSStatus fmtSt = -1, decCreateSt = -1, decRealIdrSt = -1, decShortSt = -1, decOobNalSt = -1, waitSt = -1, decHevcSt = -1;
        OSStatus decCrossA2H = -1, decCrossH2A = -1, decMultiSliceSt = -1, decStrictPropSt = -1;
        uint32_t decInfoFlags = 0;
        if (fnDecCreate) {
            CFTypeRef fmtDesc = avcCap.capturedFmt ? CFRetain(avcCap.capturedFmt) : NULL;
            if (!fmtDesc && fnH264Fmt) {
                static const uint8_t sps[] = { 0x67, 0x42, 0xc0, 0x0a, 0xd9, 0x11, 0x1e, 0x84 };
                static const uint8_t pps[] = { 0x68, 0xce, 0x3c, 0x80 };
                const uint8_t *psPtrs[2] = { sps, pps };
                const size_t psSizes[2] = { sizeof(sps), sizeof(pps) };
                fmtSt = fnH264Fmt(kCFAllocatorDefault, 2, psPtrs, psSizes, 4, &fmtDesc);
            } else if (fmtDesc) {
                fmtSt = noErr;
            }
            if (fmtSt == noErr && fmtDesc) {
                CFTypeRef decSess = NULL;
                KPVTDecompCallbackRecord cb = { NULL, NULL };
                decCreateSt = fnDecCreate(kCFAllocatorDefault, fmtDesc, NULL, NULL, &cb, &decSess);
                if (decCreateSt == noErr && decSess && fnBlkCreate && fnSmpCreate && fnDecDecode) {
                    if (fnSetProp) {
                        decStrictPropSt = fnSetProp(decSess, CFSTR("EnableStrictBitstreamValidation"), kCFBooleanFalse);
                    }
                    if (avcCap.capturedSample) {
                        decRealIdrSt = fnDecDecode(decSess, avcCap.capturedSample, 0, NULL, &decInfoFlags);
                    }
                    if (hevcCap.capturedSample) {
                        decCrossH2A = fnDecDecode(decSess, hevcCap.capturedSample, 0, NULL, &decInfoFlags);
                    }
                    static uint8_t shortNal[] = { 0x00, 0x00, 0x00, 0x01, 0x65 };
                    static uint8_t oobNal[] = { 0x7f, 0xff, 0xff, 0xf0, 0x65, 0x88, 0x84, 0x21, 0xa0 };
                    static uint8_t multiNal[] = {
                        0x00, 0x00, 0x00, 0x05, 0x65, 0x88, 0x84, 0x21, 0xa0,
                        0x00, 0x00, 0x00, 0x05, 0x61, 0x9a, 0x11, 0x22, 0x33,
                        0xff, 0xff, 0xff, 0xff, 0x61, 0x9a, 0x44, 0x55, 0x66
                    };
                    struct { const uint8_t *bytes; size_t len; OSStatus *outSt; } cases[3] = {
                        { shortNal, sizeof(shortNal), &decShortSt },
                        { oobNal, sizeof(oobNal), &decOobNalSt },
                        { multiNal, sizeof(multiNal), &decMultiSliceSt }
                    };
                    for (int ci = 0; ci < 3; ci++) {
                        CFTypeRef blk = NULL;
                        OSStatus blkSt = fnBlkCreate(kCFAllocatorDefault, (void *)cases[ci].bytes, cases[ci].len, kCFAllocatorNull, NULL, 0, cases[ci].len, 0, &blk);
                        if (blkSt == noErr && blk) {
                            CFTypeRef sbuf = NULL;
                            KPCMSampleTimingInfo timing = { { 1, 30, 1, 0 }, { ci + 1, 30, 1, 0 }, { ci + 1, 30, 1, 0 } };
                            OSStatus sbSt = fnSmpCreate(kCFAllocatorDefault, blk, true, NULL, NULL, fmtDesc, 1, 1, &timing, 1, &cases[ci].len, &sbuf);
                            if (sbSt == noErr && sbuf) {
                                *cases[ci].outSt = fnDecDecode(decSess, sbuf, 0, NULL, &decInfoFlags);
                                CFRelease(sbuf);
                            }
                            CFRelease(blk);
                        }
                    }
                    if (fnDecWait) waitSt = fnDecWait(decSess);
                }
                if (decSess) {
                    if (fnDecInv) fnDecInv(decSess);
                    CFRelease(decSess);
                }
                CFRelease(fmtDesc);
            }
            if (hevcCap.capturedFmt && hevcCap.capturedSample && fnDecDecode) {
                CFTypeRef hDec = NULL;
                KPVTDecompCallbackRecord hcb = { NULL, NULL };
                if (fnDecCreate(kCFAllocatorDefault, hevcCap.capturedFmt, NULL, NULL, &hcb, &hDec) == noErr && hDec) {
                    decHevcSt = fnDecDecode(hDec, hevcCap.capturedSample, 0, NULL, NULL);
                    if (avcCap.capturedSample) {
                        decCrossA2H = fnDecDecode(hDec, avcCap.capturedSample, 0, NULL, NULL);
                    }
                    if (fnDecWait) fnDecWait(hDec);
                    if (fnDecInv) fnDecInv(hDec);
                    CFRelease(hDec);
                }
            }
        }
        if (avcCap.capturedSample) CFRelease(avcCap.capturedSample);
        if (avcCap.capturedFmt) CFRelease(avcCap.capturedFmt);
        if (hevcCap.capturedSample) CFRelease(hevcCap.capturedSample);
        if (hevcCap.capturedFmt) CFRelease(hevcCap.capturedFmt);
        [report appendFormat:@"  AVE2 enc: avc=%d hevc=%d 16=%d 65=%d 16k=%d 65k=%d prop=%d encode=%d(fl=0x%x,sz=%zu) comp=%d hevcEnc=(%d,sz=%zu) x420=%d\n",
         (int)c64, (int)cHevc, (int)c16, (int)c65, (int)c16k, (int)c65k, (int)propSt,
         (int)encSt, encFlags, capAvcBytes, (int)compSt, (int)hevcEncSt, capHevcBytes, (int)x420St];
        [report appendFormat:@"  AVD  dec: fmt=%d create=%d idr=%d short=%d oobNal=%d multi=%d hevc=%d cross=(h2a=%d,a2h=%d) strict=%d wait=%d(fl=0x%x)\n",
         (int)fmtSt, (int)decCreateSt, (int)decRealIdrSt, (int)decShortSt, (int)decOobNalSt, (int)decMultiSliceSt, (int)decHevcSt, (int)decCrossH2A, (int)decCrossA2H, (int)decStrictPropSt, (int)waitSt, decInfoFlags];
    }

    [report appendString:@"\nVERDICT: AUDIO_COMPRESS_AUDITED\n"];
    return report;
}

@end
