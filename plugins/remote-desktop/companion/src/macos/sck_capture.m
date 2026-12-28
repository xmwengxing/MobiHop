// ScreenCaptureKit continuous capture bridge and NSPasteboard changeCount helper for macOS.
// Compiled by build.rs with `-fobjc-arc` and weak-linked against ScreenCaptureKit so binaries
// still launch on macOS 11.x (falling back to CoreGraphics when < macOS 12.3).

#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <ScreenCaptureKit/ScreenCaptureKit.h>

#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static void mrd_write_err(char *buf, size_t cap, NSString *msg) {
    if (!buf || cap == 0) {
        return;
    }
    const char *utf8 = msg ? [msg UTF8String] : "unknown error";
    if (!utf8) {
        utf8 = "unknown error";
    }
    snprintf(buf, cap, "%s", utf8);
}

static void mrd_write_err_c(char *buf, size_t cap, const char *msg) {
    if (!buf || cap == 0) {
        return;
    }
    snprintf(buf, cap, "%s", msg ? msg : "unknown error");
}

uint32_t mrd_macos_pasteboard_change_count(void) {
    @autoreleasepool {
        NSPasteboard *pb = [NSPasteboard generalPasteboard];
        if (!pb) {
            return 0;
        }
        return (uint32_t)[pb changeCount];
    }
}

@interface MrdSckShared : NSObject {
@public
    pthread_mutex_t _mutex;
    pthread_cond_t _cond;
    CVPixelBufferRef _latestPb;
    bool _hasUnread;
    bool _stopped;
    char _stopErr[256];
}
@end

@implementation MrdSckShared

- (instancetype)init {
    self = [super init];
    if (self) {
        pthread_mutex_init(&_mutex, NULL);
        pthread_cond_init(&_cond, NULL);
        _latestPb = NULL;
        _hasUnread = false;
        _stopped = false;
        _stopErr[0] = '\0';
    }
    return self;
}

- (void)dealloc {
    pthread_mutex_lock(&_mutex);
    if (_latestPb) {
        CVPixelBufferRelease(_latestPb);
        _latestPb = NULL;
    }
    pthread_mutex_unlock(&_mutex);
    pthread_cond_destroy(&_cond);
    pthread_mutex_destroy(&_mutex);
}

@end

API_AVAILABLE(macos(12.3))
@interface MrdSckDelegate : NSObject <SCStreamOutput, SCStreamDelegate>
@property(nonatomic, strong) MrdSckShared *shared;
@end

@implementation MrdSckDelegate

- (void)stream:(SCStream *)stream
    didOutputSampleBuffer:(CMSampleBufferRef)sampleBuffer
                   ofType:(SCStreamOutputType)type {
    if (type != SCStreamOutputTypeScreen || !sampleBuffer || !CMSampleBufferIsValid(sampleBuffer)) {
        return;
    }
    CFArrayRef attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, false);
    if (!attachments || CFArrayGetCount(attachments) == 0) {
        return;
    }
    CFDictionaryRef info = (CFDictionaryRef)CFArrayGetValueAtIndex(attachments, 0);
    CFTypeRef statusVal = CFDictionaryGetValue(info, (__bridge const void *)SCStreamFrameInfoStatus);
    if (!statusVal) {
        return;
    }
    NSInteger status = [(__bridge NSNumber *)statusVal integerValue];
    if (status != SCFrameStatusComplete) {
        return;
    }
    CVImageBufferRef imgBuf = CMSampleBufferGetImageBuffer(sampleBuffer);
    if (!imgBuf) {
        return;
    }
    if (CVPixelBufferGetPixelFormatType(imgBuf) != kCVPixelFormatType_32BGRA) {
        return;
    }
    if (CVPixelBufferIsPlanar(imgBuf)) {
        return;
    }

    CVPixelBufferRetain(imgBuf);
    MrdSckShared *st = self.shared;
    pthread_mutex_lock(&st->_mutex);
    if (st->_latestPb) {
        CVPixelBufferRelease(st->_latestPb);
    }
    st->_latestPb = imgBuf;
    st->_hasUnread = true;
    pthread_cond_signal(&st->_cond);
    pthread_mutex_unlock(&st->_mutex);
}

- (void)stream:(SCStream *)stream didStopWithError:(NSError *)error {
    MrdSckShared *st = self.shared;
    if (!st) {
        return;
    }
    NSString *desc = error ? [error localizedDescription] : @"ScreenCaptureKit stream stopped";
    const char *utf8 = desc ? [desc UTF8String] : "ScreenCaptureKit stream stopped";
    pthread_mutex_lock(&st->_mutex);
    st->_stopped = true;
    snprintf(st->_stopErr, sizeof(st->_stopErr), "%s", utf8 ? utf8 : "stream stopped");
    pthread_cond_broadcast(&st->_cond);
    pthread_mutex_unlock(&st->_mutex);
}

@end

API_AVAILABLE(macos(12.3))
static SCStreamConfiguration *mrd_make_sck_config(uint32_t width, uint32_t height, bool shows_cursor) {
    SCStreamConfiguration *cfg = [[SCStreamConfiguration alloc] init];
    cfg.width = width;
    cfg.height = height;
    cfg.pixelFormat = kCVPixelFormatType_32BGRA;
    cfg.minimumFrameInterval = CMTimeMake(1, 120);
    cfg.queueDepth = 3;
    cfg.scalesToFit = NO;
    cfg.showsCursor = shows_cursor ? YES : NO;
    cfg.colorSpaceName = kCGColorSpaceSRGB;
    return cfg;
}

API_AVAILABLE(macos(12.3))
@interface MrdSckHandle : NSObject
@property(nonatomic, strong) SCStream *stream;
@property(nonatomic, strong) MrdSckDelegate *delegate;
@property(nonatomic, strong) MrdSckShared *shared;
@property(nonatomic, strong) dispatch_queue_t queue;
@property(nonatomic, assign) uint32_t width;
@property(nonatomic, assign) uint32_t height;
@property(nonatomic, assign) bool showsCursor;
@end

@implementation MrdSckHandle
@end

static int64_t mrd_now_monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

void *mrd_sck_create(uint32_t display_id,
                     uint32_t width,
                     uint32_t height,
                     int shows_cursor,
                     char *err_buf,
                     size_t err_cap) {
    @autoreleasepool {
        if (width == 0 || height == 0) {
            mrd_write_err_c(err_buf, err_cap, "invalid ScreenCaptureKit dimensions");
            return NULL;
        }
        if (@available(macOS 12.3, *)) {
            dispatch_semaphore_t contentSem = dispatch_semaphore_create(0);
            __block SCShareableContent *content = nil;
            __block NSError *contentErr = nil;
            [SCShareableContent getShareableContentExcludingDesktopWindows:NO
                                                       onScreenWindowsOnly:YES
                                                         completionHandler:^(SCShareableContent *sc, NSError *err) {
                                                             content = sc;
                                                             contentErr = err;
                                                             dispatch_semaphore_signal(contentSem);
                                                         }];
            dispatch_time_t waitContent = dispatch_time(DISPATCH_TIME_NOW, 5LL * NSEC_PER_SEC);
            if (dispatch_semaphore_wait(contentSem, waitContent) != 0) {
                mrd_write_err_c(err_buf, err_cap, "getShareableContent timed out");
                return NULL;
            }
            if (contentErr || !content) {
                mrd_write_err(err_buf, err_cap,
                              contentErr ? [contentErr localizedDescription]
                                         : @"getShareableContent returned nil");
                return NULL;
            }

            SCDisplay *target = nil;
            for (SCDisplay *d in content.displays) {
                if (d.displayID == display_id) {
                    target = d;
                    break;
                }
            }
            if (!target) {
                NSString *msg = [NSString stringWithFormat:@"SCDisplay not found for displayID=%u", display_id];
                mrd_write_err(err_buf, err_cap, msg);
                return NULL;
            }

            SCContentFilter *filter = [[SCContentFilter alloc] initWithDisplay:target excludingWindows:@[]];
            bool cursor = shows_cursor != 0;
            SCStreamConfiguration *cfg = mrd_make_sck_config(width, height, cursor);
            MrdSckShared *shared = [[MrdSckShared alloc] init];
            MrdSckDelegate *delegate = [[MrdSckDelegate alloc] init];
            delegate.shared = shared;

            SCStream *stream = [[SCStream alloc] initWithFilter:filter configuration:cfg delegate:delegate];
            dispatch_queue_t queue = dispatch_queue_create("mobihop.rd.sck", DISPATCH_QUEUE_SERIAL);
            NSError *addErr = nil;
            BOOL added = [stream addStreamOutput:delegate
                                            type:SCStreamOutputTypeScreen
                              sampleHandlerQueue:queue
                                           error:&addErr];
            if (!added) {
                mrd_write_err(err_buf, err_cap,
                              addErr ? [addErr localizedDescription] : @"addStreamOutput failed");
                return NULL;
            }

            dispatch_semaphore_t startSem = dispatch_semaphore_create(0);
            __block NSError *startErr = nil;
            [stream startCaptureWithCompletionHandler:^(NSError *err) {
                startErr = err;
                dispatch_semaphore_signal(startSem);
            }];
            dispatch_time_t waitStart = dispatch_time(DISPATCH_TIME_NOW, 5LL * NSEC_PER_SEC);
            if (dispatch_semaphore_wait(startSem, waitStart) != 0) {
                mrd_write_err_c(err_buf, err_cap, "startCapture timed out");
                return NULL;
            }
            if (startErr) {
                mrd_write_err(err_buf, err_cap, [startErr localizedDescription]);
                return NULL;
            }

            MrdSckHandle *handle = [[MrdSckHandle alloc] init];
            handle.stream = stream;
            handle.delegate = delegate;
            handle.shared = shared;
            handle.queue = queue;
            handle.width = width;
            handle.height = height;
            handle.showsCursor = cursor;
            return (void *)CFBridgingRetain(handle);
        } else {
            mrd_write_err_c(err_buf, err_cap, "ScreenCaptureKit requires macOS 12.3 or later");
            return NULL;
        }
    }
}

// Return codes:
//   1 = fresh frame copied into dst_bgra
//   0 = timeout / no new complete frame
//   2 = pixel buffer dimensions changed (*out_w / *out_h updated, frame kept unread)
//  -1 = stream stopped or copy error (err_buf populated)
int mrd_sck_next_frame(void *ctx,
                       uint32_t timeout_ms,
                       uint8_t *dst_bgra,
                       uint32_t dst_w,
                       uint32_t dst_h,
                       uint32_t *out_w,
                       uint32_t *out_h,
                       char *err_buf,
                       size_t err_cap) {
    if (!ctx || !dst_bgra || !out_w || !out_h) {
        mrd_write_err_c(err_buf, err_cap, "invalid arguments to mrd_sck_next_frame");
        return -1;
    }
    @autoreleasepool {
        if (@available(macOS 12.3, *)) {
            MrdSckHandle *handle = (__bridge MrdSckHandle *)ctx;
            MrdSckShared *st = handle.shared;

            pthread_mutex_lock(&st->_mutex);
            if (!st->_hasUnread && !st->_stopped && timeout_ms > 0) {
                int64_t deadline = mrd_now_monotonic_ns() + (int64_t)timeout_ms * 1000000LL;
                while (!st->_hasUnread && !st->_stopped) {
                    int64_t remain = deadline - mrd_now_monotonic_ns();
                    if (remain <= 0) {
                        break;
                    }
                    struct timespec rel;
                    rel.tv_sec = (time_t)(remain / 1000000000LL);
                    rel.tv_nsec = (long)(remain % 1000000000LL);
                    int rc = pthread_cond_timedwait_relative_np(&st->_cond, &st->_mutex, &rel);
                    if (rc == ETIMEDOUT) {
                        break;
                    }
                }
            }

            if (!st->_hasUnread) {
                if (st->_stopped) {
                    mrd_write_err_c(err_buf, err_cap,
                                    st->_stopErr[0] ? st->_stopErr : "ScreenCaptureKit stream stopped");
                    pthread_mutex_unlock(&st->_mutex);
                    return -1;
                }
                pthread_mutex_unlock(&st->_mutex);
                return 0;
            }

            CVPixelBufferRef pb = st->_latestPb;
            if (!pb) {
                st->_hasUnread = false;
                pthread_mutex_unlock(&st->_mutex);
                return 0;
            }

            size_t pw = CVPixelBufferGetWidth(pb);
            size_t ph = CVPixelBufferGetHeight(pb);
            if (pw == 0 || ph == 0) {
                st->_hasUnread = false;
                pthread_mutex_unlock(&st->_mutex);
                return 0;
            }
            if ((uint32_t)pw != dst_w || (uint32_t)ph != dst_h) {
                *out_w = (uint32_t)pw;
                *out_h = (uint32_t)ph;
                pthread_mutex_unlock(&st->_mutex);
                return 2;
            }

            CVPixelBufferRetain(pb);
            st->_hasUnread = false;
            pthread_mutex_unlock(&st->_mutex);

            CVReturn lockRc = CVPixelBufferLockBaseAddress(pb, kCVPixelBufferLock_ReadOnly);
            if (lockRc != kCVReturnSuccess) {
                CVPixelBufferRelease(pb);
                NSString *msg = [NSString stringWithFormat:@"CVPixelBufferLockBaseAddress failed rc=%d", lockRc];
                mrd_write_err(err_buf, err_cap, msg);
                return -1;
            }
            const uint8_t *base = (const uint8_t *)CVPixelBufferGetBaseAddress(pb);
            size_t bpr = CVPixelBufferGetBytesPerRow(pb);
            size_t rowBytes = pw * 4;
            if (!base || bpr < rowBytes) {
                CVPixelBufferUnlockBaseAddress(pb, kCVPixelBufferLock_ReadOnly);
                CVPixelBufferRelease(pb);
                mrd_write_err_c(err_buf, err_cap, "invalid CVPixelBuffer base address or bytesPerRow");
                return -1;
            }
            for (size_t y = 0; y < ph; y++) {
                memcpy(dst_bgra + y * rowBytes, base + y * bpr, rowBytes);
            }
            CVPixelBufferUnlockBaseAddress(pb, kCVPixelBufferLock_ReadOnly);
            CVPixelBufferRelease(pb);

            *out_w = (uint32_t)pw;
            *out_h = (uint32_t)ph;
            return 1;
        } else {
            mrd_write_err_c(err_buf, err_cap, "ScreenCaptureKit requires macOS 12.3 or later");
            return -1;
        }
    }
}

void mrd_sck_set_shows_cursor(void *ctx, int shows_cursor) {
    if (!ctx) {
        return;
    }
    @autoreleasepool {
        if (@available(macOS 12.3, *)) {
            MrdSckHandle *handle = (__bridge MrdSckHandle *)ctx;
            bool want = shows_cursor != 0;
            if (handle.showsCursor == want) {
                return;
            }
            handle.showsCursor = want;
            SCStreamConfiguration *cfg = mrd_make_sck_config(handle.width, handle.height, want);
            [handle.stream updateConfiguration:cfg completionHandler:^(NSError *err) {
                (void)err;
            }];
        }
    }
}

void mrd_sck_destroy(void *ctx) {
    if (!ctx) {
        return;
    }
    @autoreleasepool {
        if (@available(macOS 12.3, *)) {
            MrdSckHandle *handle = (MrdSckHandle *)CFBridgingRelease(ctx);
            dispatch_semaphore_t stopSem = dispatch_semaphore_create(0);
            [handle.stream stopCaptureWithCompletionHandler:^(NSError *err) {
                (void)err;
                dispatch_semaphore_signal(stopSem);
            }];
            dispatch_time_t waitStop = dispatch_time(DISPATCH_TIME_NOW, 2LL * NSEC_PER_SEC);
            dispatch_semaphore_wait(stopSem, waitStop);
            NSError *rmErr = nil;
            [handle.stream removeStreamOutput:handle.delegate
                                         type:SCStreamOutputTypeScreen
                                        error:&rmErr];
            handle.stream = nil;
            handle.delegate = nil;
        }
    }
}
