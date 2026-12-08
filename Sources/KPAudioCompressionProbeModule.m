#import "KPAudioCompressionProbeModule.h"
#import "KPSoftSymbols.h"
#import <UIKit/UIKit.h>
#import <AVFoundation/AVFoundation.h>
#import <AudioToolbox/AudioToolbox.h>
#import <dlfcn.h>
#import <string.h>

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

    [report appendString:@"\nVERDICT: AUDIO_COMPRESS_AUDITED\n"];
    return report;
}

@end
