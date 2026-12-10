#import "KPLog.h"

#import <errno.h>
#import <fcntl.h>
#import <os/log.h>
#import <stdio.h>
#import <string.h>
#import <unistd.h>

static NSString *gKPLivePath;
static NSFileHandle *gKPLiveHandle;
static BOOL gKPRotationDone;

static NSString *KPEnsureDocumentsDir(void) {
    NSString *documents = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
    NSError *error = nil;
    if (![[NSFileManager defaultManager] createDirectoryAtPath:documents
                                  withIntermediateDirectories:YES
                                                   attributes:nil
                                                        error:&error]) {
        os_log_error(OS_LOG_DEFAULT, "[KexProofV5] log directory: %{public}s", error.localizedDescription.UTF8String);
        return nil;
    }
    return documents;
}

static void KPFsyncDirectory(NSString *path) {
    int dirFd = open(path.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
    if (dirFd >= 0) {
        fsync(dirFd);
        close(dirFd);
    }
}

static BOOL KPOpenLiveLog(void) {
    if (gKPLiveHandle) return YES;
    NSString *documents = KPEnsureDocumentsDir();
    if (!documents) return NO;
    if (!gKPLivePath) {
        gKPLivePath = [documents stringByAppendingPathComponent:@"kexproofv5-live.log"];
    }
    if (!gKPRotationDone) {
        NSDateFormatter *formatter = [[NSDateFormatter alloc] init];
        formatter.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
        formatter.dateFormat = @"yyyyMMdd-HHmmss";
        NSString *previous = [documents stringByAppendingPathComponent:
                              [NSString stringWithFormat:@"kexproofv5-prev-%@.log",
                               [formatter stringFromDate:[NSDate date]]]];
        if (rename(gKPLivePath.fileSystemRepresentation, previous.fileSystemRepresentation) != 0 && errno != ENOENT) {
            os_log_error(OS_LOG_DEFAULT, "[KexProofV5] log rotation: %{public}s", strerror(errno));
            return NO;
        }
        KPFsyncDirectory(documents);
        gKPRotationDone = YES;
    }
    int descriptor = open(gKPLivePath.fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (descriptor < 0) {
        os_log_error(OS_LOG_DEFAULT, "[KexProofV5] log open: %{public}s", strerror(errno));
        return NO;
    }
    gKPLiveHandle = [[NSFileHandle alloc] initWithFileDescriptor:descriptor closeOnDealloc:YES];
    return YES;
}

@interface KPLog () {
    NSMutableString *_transcript;
    dispatch_queue_t _queue;
}
@end

@implementation KPLog

+ (instancetype)shared {
    static KPLog *instance;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[KPLog alloc] init];
    });
    return instance;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _transcript = [NSMutableString string];
        _queue = dispatch_queue_create("com.stealth.kexproofv5.log", DISPATCH_QUEUE_SERIAL);
    }
    return self;
}

- (void)append:(NSString *)text {
    if (!text.length) return;
    NSString *line = [text hasSuffix:@"\n"] ? text : [text stringByAppendingString:@"\n"];
    os_log(OS_LOG_DEFAULT, "[KexProofV5] %{public}s",
           [line stringByTrimmingCharactersInSet:NSCharacterSet.newlineCharacterSet].UTF8String);
    @synchronized (KPLog.class) {
        if (KPOpenLiveLog()) {
            @try {
                [gKPLiveHandle writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
                [gKPLiveHandle synchronizeFile];
            } @catch (NSException *exception) {
                os_log_error(OS_LOG_DEFAULT, "[KexProofV5] log write: %{public}s", exception.reason.UTF8String);
                @try { [gKPLiveHandle closeFile]; } @catch (NSException *ignored) {}
                gKPLiveHandle = nil;
            }
        }
    }
    dispatch_async(_queue, ^{
        [_transcript appendString:line];
        if (_transcript.length > 524288) {
            [_transcript deleteCharactersInRange:NSMakeRange(0, _transcript.length - 393216)];
        }
        void (^handler)(NSString *) = self.onAppend;
        if (handler) {
            dispatch_async(dispatch_get_main_queue(), ^{
                handler(line);
            });
        }
    });
}

- (void)appendFormat:(NSString *)format, ... {
    va_list arguments;
    va_start(arguments, format);
    NSString *text = [[NSString alloc] initWithFormat:format arguments:arguments];
    va_end(arguments);
    [self append:text];
}

- (NSString *)transcript {
    __block NSString *result;
    dispatch_sync(_queue, ^{
        result = [_transcript copy];
    });
    return result ?: @"";
}

- (void)setBreadcrumb:(NSString *)step {
    if (!step.length) return;
    NSString *documents = KPEnsureDocumentsDir();
    if (documents) {
        NSString *bcPath = [documents stringByAppendingPathComponent:@"kexproofv5-breadcrumb.txt"];
        NSString *payload = [NSString stringWithFormat:@"%@\n", step];
        NSData *data = [payload dataUsingEncoding:NSUTF8StringEncoding];
        int fd = open(bcPath.fileSystemRepresentation, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) {
            if (data.length > 0) {
                (void)write(fd, data.bytes, data.length);
            }
            fsync(fd);
            close(fd);
            KPFsyncDirectory(documents);
        }
    }
    [self appendFormat:@"[breadcrumb] %@", step];
}

- (void)clearBreadcrumb {
    NSString *documents = KPEnsureDocumentsDir();
    if (!documents) return;
    NSString *bcPath = [documents stringByAppendingPathComponent:@"kexproofv5-breadcrumb.txt"];
    if (unlink(bcPath.fileSystemRepresentation) == 0) {
        KPFsyncDirectory(documents);
    }
}

- (nullable NSString *)recoverPreviousSessionSummaryWithUnfinishedOut:(BOOL *)unfinishedOut {
    if (unfinishedOut) *unfinishedOut = NO;
    NSString *documents = KPEnsureDocumentsDir();
    if (!documents) return nil;

    NSString *bcPath = [documents stringByAppendingPathComponent:@"kexproofv5-breadcrumb.txt"];
    NSString *bcText = [[NSString stringWithContentsOfFile:bcPath encoding:NSUTF8StringEncoding error:nil]
                        stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];

    NSString *livePath = [documents stringByAppendingPathComponent:@"kexproofv5-live.log"];
    NSString *logPathToInspect = nil;
    NSDictionary *liveAttrs = [[NSFileManager defaultManager] attributesOfItemAtPath:livePath error:nil];
    if (liveAttrs && [liveAttrs[NSFileSize] unsignedLongLongValue] > 0) {
        logPathToInspect = livePath;
    } else {
        NSArray<NSString *> *items = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:documents error:nil];
        NSArray<NSString *> *prevs = [[items filteredArrayUsingPredicate:
                                       [NSPredicate predicateWithBlock:^BOOL(NSString *name, NSDictionary *b) {
            (void)b;
            return [name hasPrefix:@"kexproofv5-prev-"] && [name hasSuffix:@".log"];
        }]] sortedArrayUsingSelector:@selector(compare:)];
        for (NSString *cand in [prevs reverseObjectEnumerator]) {
            NSString *full = [documents stringByAppendingPathComponent:cand];
            NSDictionary *attrs = [[NSFileManager defaultManager] attributesOfItemAtPath:full error:nil];
            if ([attrs[NSFileSize] unsignedLongLongValue] > 0) {
                logPathToInspect = full;
                break;
            }
        }
    }

    if (!bcText.length && !logPathToInspect) return nil;

    NSMutableString *summary = [NSMutableString stringWithString:@"=== Previous Session Recovery ==="];
    BOOL unfinished = bcText.length > 0;
    if (bcText.length) {
        [summary appendFormat:@"\nunfinished_breadcrumb: %@", bcText];
    }

    if (logPathToInspect) {
        NSString *raw = [NSString stringWithContentsOfFile:logPathToInspect encoding:NSUTF8StringEncoding error:nil];
        if (raw.length) {
            NSMutableArray<NSString *> *nonEmpty = [NSMutableArray array];
            for (NSString *l in [raw componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) {
                if (l.length) [nonEmpty addObject:l];
            }
            NSString *header = nonEmpty.firstObject ?: @"unknown";
            NSUInteger tailCount = MIN((NSUInteger)20, nonEmpty.count);
            NSArray<NSString *> *tail = [nonEmpty subarrayWithRange:NSMakeRange(nonEmpty.count - tailCount, tailCount)];
            BOOL sawVerdictAfterLastHeader = YES;
            for (NSString *l in nonEmpty) {
                if ([l hasPrefix:@"=== "] && ![l hasPrefix:@"=== KexProofV5 "]) {
                    sawVerdictAfterLastHeader = NO;
                } else if ([l hasPrefix:@"VERDICT:"]) {
                    sawVerdictAfterLastHeader = YES;
                }
            }
            if (!sawVerdictAfterLastHeader) {
                unfinished = YES;
            }
            [summary appendFormat:@"\nsource: %@ (header: %@ | cleanEnd=%@)",
             logPathToInspect.lastPathComponent, header, sawVerdictAfterLastHeader ? @"YES" : @"NO"];
            [summary appendString:@"\nlast_lines:"];
            for (NSString *tl in tail) {
                NSString *clipped = tl.length > 220 ? [[tl substringToIndex:220] stringByAppendingString:@"..."] : tl;
                [summary appendFormat:@"\n  %@", clipped];
            }
        }
    }

    if (!unfinished) {
        return nil;
    }
    if (unfinishedOut) *unfinishedOut = unfinished;
    return summary;
}

@end
