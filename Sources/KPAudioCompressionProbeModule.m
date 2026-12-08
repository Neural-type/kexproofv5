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
            // Valid 48 kHz 320 kbps stereo AC-3 frame (frmsizecod=0x1c -> 640 words = 1280 bytes, bsid=8, acmod=2)
            feedCtx.frame[0] = 0x0b;
            feedCtx.frame[1] = 0x77;
            feedCtx.frame[4] = 0x1c;
            feedCtx.frame[5] = 0x40;
            feedCtx.frame[6] = 0x40;
            // CRC1 covers 5/8 of 640 words = 400 words (bytes 4..799); CRC2 covers bytes 800..1277
            uint16_t crc1 = KPAC3Crc16(&feedCtx.frame[4], 800 - 4);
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
