// macOS VideoToolbox hardware decode probe/decoder bridge, HDR display check,
// and direct NSPasteboard file/dir/image C-ABI helpers.
// Compiled by build.rs with `-fobjc-arc`.

#import <AppKit/AppKit.h>
#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <VideoToolbox/VideoToolbox.h>

#include <dlfcn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void mrd_vt_set_err(char *buf, size_t cap, const char *msg) {
    if (!buf || cap == 0) {
        return;
    }
    snprintf(buf, cap, "%s", msg ? msg : "unknown error");
}

static void mrd_vt_set_err_status(char *buf, size_t cap, const char *op, OSStatus st) {
    if (!buf || cap == 0) {
        return;
    }
    snprintf(buf, cap, "%s failed (OSStatus=%d)", op ? op : "vt", (int)st);
}

static double mrd_vt_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

void mrd_macos_free_buf(void *ptr) {
    free(ptr);
}

// ---------------------------------------------------------------------------
// Direct NSPasteboard C-ABI (files/folders + PNG image, avoids osascript cost)
// ---------------------------------------------------------------------------

int mrd_macos_pasteboard_read_paths(int include_dirs, char *out_buf, size_t cap, size_t *out_len) {
    if (out_len) {
        *out_len = 0;
    }
    if (!out_buf || cap == 0) {
        return -1;
    }
    out_buf[0] = '\0';
    @autoreleasepool {
        NSPasteboard *pb = [NSPasteboard generalPasteboard];
        if (!pb) {
            return -1;
        }
        NSDictionary *opts = @{ NSPasteboardURLReadingFileURLsOnlyKey : @YES };
        NSArray *urls = [pb readObjectsForClasses:@[ [NSURL class] ] options:opts];
        if (!urls || urls.count == 0) {
            return 0;
        }
        NSFileManager *fm = [NSFileManager defaultManager];
        size_t pos = 0;
        size_t count = 0;
        for (NSURL *url in urls) {
            if (count >= 256) {
                break;
            }
            if (![url isFileURL]) {
                continue;
            }
            NSString *path = [url path];
            if (!path || path.length == 0) {
                continue;
            }
            if ([path containsString:@"\n"] || [path containsString:@"\r"]) {
                continue;
            }
            BOOL isDir = NO;
            if (![fm fileExistsAtPath:path isDirectory:&isDir]) {
                continue;
            }
            if (isDir && !include_dirs) {
                continue;
            }
            const char *utf8 = [path UTF8String];
            if (!utf8) {
                continue;
            }
            size_t len = strlen(utf8);
            if (pos + len + 2 > cap) {
                break;
            }
            memcpy(out_buf + pos, utf8, len);
            pos += len;
            out_buf[pos++] = '\n';
            count++;
        }
        out_buf[pos] = '\0';
        if (out_len) {
            *out_len = pos;
        }
        return (int)count;
    }
}

int mrd_macos_pasteboard_write_paths(const char *const *paths, size_t count) {
    if (!paths || count == 0 || count > 256) {
        return -1;
    }
    @autoreleasepool {
        NSMutableArray<NSURL *> *urls = [NSMutableArray arrayWithCapacity:count];
        for (size_t i = 0; i < count; i++) {
            if (!paths[i]) {
                continue;
            }
            NSString *s = [NSString stringWithUTF8String:paths[i]];
            if (!s || s.length == 0) {
                continue;
            }
            [urls addObject:[NSURL fileURLWithPath:s]];
        }
        if (urls.count == 0) {
            return -1;
        }
        NSPasteboard *pb = [NSPasteboard generalPasteboard];
        if (!pb) {
            return -1;
        }
        [pb clearContents];
        BOOL ok = [pb writeObjects:urls];
        return ok ? 0 : -1;
    }
}

int mrd_macos_pasteboard_read_png(uint8_t **out_data,
                                  size_t *out_len,
                                  uint32_t *out_w,
                                  uint32_t *out_h) {
    if (out_data) *out_data = NULL;
    if (out_len) *out_len = 0;
    if (out_w) *out_w = 0;
    if (out_h) *out_h = 0;
    @autoreleasepool {
        NSPasteboard *pb = [NSPasteboard generalPasteboard];
        if (!pb) {
            return -1;
        }
        NSData *png = [pb dataForType:NSPasteboardTypePNG];
        NSBitmapImageRep *rep = nil;
        if (png && png.length > 0) {
            rep = [NSBitmapImageRep imageRepWithData:png];
        } else {
            NSData *tiff = [pb dataForType:NSPasteboardTypeTIFF];
            if (!tiff || tiff.length == 0) {
                return 0; // no image on pasteboard
            }
            rep = [NSBitmapImageRep imageRepWithData:tiff];
            if (!rep) {
                return 0;
            }
            png = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
        }
        if (!png || png.length == 0 || !rep) {
            return 0;
        }
        NSInteger pw = [rep pixelsWide];
        NSInteger ph = [rep pixelsHigh];
        if (pw <= 0 || ph <= 0 || pw > 16384 || ph > 16384) {
            return 0;
        }
        // Guard against oversized pasteboard images (32 MiB cap).
        if (png.length > 32 * 1024 * 1024) {
            return -2;
        }
        uint8_t *buf = (uint8_t *)malloc(png.length);
        if (!buf) {
            return -1;
        }
        memcpy(buf, png.bytes, png.length);
        if (out_data) *out_data = buf;
        if (out_len) *out_len = png.length;
        if (out_w) *out_w = (uint32_t)pw;
        if (out_h) *out_h = (uint32_t)ph;
        return 1;
    }
}

int mrd_macos_pasteboard_write_png(const uint8_t *data, size_t len) {
    if (!data || len == 0 || len > 32 * 1024 * 1024) {
        return -1;
    }
    @autoreleasepool {
        NSData *png = [NSData dataWithBytes:data length:len];
        NSBitmapImageRep *rep = [NSBitmapImageRep imageRepWithData:png];
        if (!rep) {
            return -1;
        }
        NSData *tiff = [rep TIFFRepresentation];
        NSPasteboard *pb = [NSPasteboard generalPasteboard];
        if (!pb) {
            return -1;
        }
        [pb clearContents];
        NSMutableArray<NSPasteboardType> *types = [NSMutableArray arrayWithObject:NSPasteboardTypePNG];
        if (tiff) {
            [types addObject:NSPasteboardTypeTIFF];
        }
        [pb declareTypes:types owner:nil];
        BOOL ok = [pb setData:png forType:NSPasteboardTypePNG];
        if (tiff) {
            [pb setData:tiff forType:NSPasteboardTypeTIFF];
        }
        return ok ? 0 : -1;
    }
}

// ---------------------------------------------------------------------------
// HDR Display Probe (thread-safe CoreGraphics baseline + NSScreen on main)
// ---------------------------------------------------------------------------

int mrd_macos_any_display_hdr(void) {
    @autoreleasepool {
        if ([NSThread isMainThread] && NSApp != nil) {
            for (NSScreen *screen in [NSScreen screens]) {
                if (screen.maximumPotentialExtendedDynamicRangeColorComponentValue > 1.01) {
                    return 1;
                }
            }
            return 0;
        }
        CGDirectDisplayID ids[32];
        uint32_t count = 0;
        if (CGGetActiveDisplayList(32, ids, &count) != kCGErrorSuccess || count == 0) {
            return 0;
        }
        int any_hdr = 0;
        for (uint32_t i = 0; i < count; i++) {
            CGColorSpaceRef cs = CGDisplayCopyColorSpace(ids[i]);
            if (!cs) {
                continue;
            }
            if (@available(macOS 10.15.4, *)) {
                if (CGColorSpaceUsesITUR_2100TF(cs)) {
                    any_hdr = 1;
                }
            }
            if (!any_hdr) {
                CFStringRef name = CGColorSpaceGetName(cs);
                if (name) {
                    NSString *ns = (__bridge NSString *)name;
                    if ([ns containsString:@"2100"] || [ns containsString:@"PQ"] ||
                        [ns containsString:@"HLG"] || [ns containsString:@"2020"]) {
                        any_hdr = 1;
                    }
                }
            }
            CGColorSpaceRelease(cs);
            if (any_hdr) {
                break;
            }
        }
        return any_hdr;
    }
}

// ---------------------------------------------------------------------------
// VideoToolbox Hardware Decode Probe & Low-Latency Decoder
// ---------------------------------------------------------------------------

typedef Boolean (*VTIsHardwareDecodeSupportedFn)(CMVideoCodecType codecType);

int mrd_vt_hw_decode_supported(uint32_t codec_fourcc) {
    static VTIsHardwareDecodeSupportedFn fn = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        void *sym = dlsym(RTLD_DEFAULT, "VTIsHardwareDecodeSupported");
        if (sym) {
            fn = (VTIsHardwareDecodeSupportedFn)sym;
        }
    });
    if (!fn) {
        return 0;
    }
    return fn((CMVideoCodecType)codec_fourcc) ? 1 : 0;
}

typedef struct {
    CVPixelBufferRef pixel_buffer;
    OSStatus status;
    uint32_t width;
    uint32_t height;
    bool got_frame;
} MrdVtFrameOut;

static void mrd_vt_output_cb(void *decompressionOutputRefCon,
                             void *sourceFrameRefCon,
                             OSStatus status,
                             VTDecodeInfoFlags infoFlags,
                             CVImageBufferRef imageBuffer,
                             CMTime presentationTimeStamp,
                             CMTime presentationDuration) {
    (void)decompressionOutputRefCon;
    (void)infoFlags;
    (void)presentationTimeStamp;
    (void)presentationDuration;
    MrdVtFrameOut *out = (MrdVtFrameOut *)sourceFrameRefCon;
    if (!out) {
        return;
    }
    out->status = status;
    if (status == noErr && imageBuffer) {
        out->pixel_buffer = CVPixelBufferRetain(imageBuffer);
        out->width = (uint32_t)CVPixelBufferGetWidth(imageBuffer);
        out->height = (uint32_t)CVPixelBufferGetHeight(imageBuffer);
        out->got_frame = true;
    }
}

static OSType mrd_vt_pixel_format(int pixel_fmt) {
    // 0 = NV12 (420v), 1 = YUV444 -> BGRA8 (full chroma single-texture Metal sample), 2 = P010 (x420)
    if (pixel_fmt == 2) {
        return kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange;
    }
    if (pixel_fmt == 1) {
        return kCVPixelFormatType_32BGRA;
    }
    return kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange;
}

static OSStatus mrd_vt_make_format_desc(int codec,
                                        const uint8_t *const *ps_ptrs,
                                        const size_t *ps_lens,
                                        size_t ps_count,
                                        CMVideoFormatDescriptionRef *out_desc) {
    if (!out_desc || ps_count == 0) {
        return kCMFormatDescriptionError_InvalidParameter;
    }
    if (codec == 1) {
        // HEVC (VPS, SPS, PPS)
        return CMVideoFormatDescriptionCreateFromHEVCParameterSets(
            kCFAllocatorDefault,
            ps_count,
            ps_ptrs,
            ps_lens,
            4,
            NULL,
            out_desc);
    }
    // H.264 (SPS, PPS)
    return CMVideoFormatDescriptionCreateFromH264ParameterSets(
        kCFAllocatorDefault,
        ps_count,
        ps_ptrs,
        ps_lens,
        4,
        out_desc);
}

static bool mrd_vt_session_using_hw(VTDecompressionSessionRef session) {
    if (!session) {
        return false;
    }
    CFTypeRef val = NULL;
    OSStatus st = VTSessionCopyProperty(
        session,
        kVTDecompressionPropertyKey_UsingHardwareAcceleratedVideoDecoder,
        kCFAllocatorDefault,
        &val);
    if (st != noErr || !val) {
        return false;
    }
    bool hw = false;
    if (CFGetTypeID(val) == CFBooleanGetTypeID()) {
        hw = CFBooleanGetValue((CFBooleanRef)val);
    }
    CFRelease(val);
    return hw;
}

typedef struct {
    int codec; // 0=h264, 1=hevc, 2=av1
    int pixel_fmt; // 0=nv12, 1=yuv444, 2=p010
    int require_hw;
    CMVideoFormatDescriptionRef fmt_desc;
    VTDecompressionSessionRef session;
    bool using_hw;
} MrdVtDecoder;

static void mrd_vt_decoder_teardown(MrdVtDecoder *d) {
    if (!d) {
        return;
    }
    if (d->session) {
        VTDecompressionSessionWaitForAsynchronousFrames(d->session);
        VTDecompressionSessionInvalidate(d->session);
        CFRelease(d->session);
        d->session = NULL;
    }
    if (d->fmt_desc) {
        CFRelease(d->fmt_desc);
        d->fmt_desc = NULL;
    }
    d->using_hw = false;
}

void *mrd_vt_decoder_create(int codec, int pixel_fmt, int require_hw) {
    MrdVtDecoder *d = (MrdVtDecoder *)calloc(1, sizeof(MrdVtDecoder));
    if (!d) {
        return NULL;
    }
    d->codec = codec;
    d->pixel_fmt = pixel_fmt;
    d->require_hw = require_hw;
    return d;
}

void mrd_vt_decoder_flush(void *handle) {
    MrdVtDecoder *d = (MrdVtDecoder *)handle;
    if (d && d->session) {
        VTDecompressionSessionWaitForAsynchronousFrames(d->session);
    }
}

void mrd_vt_decoder_destroy(void *handle) {
    MrdVtDecoder *d = (MrdVtDecoder *)handle;
    if (!d) {
        return;
    }
    mrd_vt_decoder_teardown(d);
    free(d);
}

int mrd_vt_decoder_using_hw(void *handle) {
    MrdVtDecoder *d = (MrdVtDecoder *)handle;
    return (d && d->using_hw) ? 1 : 0;
}

int mrd_vt_decoder_configure(void *handle,
                             const uint8_t *const *ps_ptrs,
                             const size_t *ps_lens,
                             size_t ps_count,
                             char *err_buf,
                             size_t err_cap) {
    MrdVtDecoder *d = (MrdVtDecoder *)handle;
    if (!d) {
        mrd_vt_set_err(err_buf, err_cap, "null decoder handle");
        return -1;
    }
    if (d->codec == 2) {
        mrd_vt_set_err(err_buf, err_cap, "AV1 VideoToolbox format description requires OBUs");
        return -1;
    }
    mrd_vt_decoder_teardown(d);

    CMVideoFormatDescriptionRef desc = NULL;
    OSStatus st = mrd_vt_make_format_desc(d->codec, ps_ptrs, ps_lens, ps_count, &desc);
    if (st != noErr || !desc) {
        mrd_vt_set_err_status(err_buf, err_cap, "CMVideoFormatDescriptionCreate", st);
        return -1;
    }

    NSMutableDictionary *spec = [NSMutableDictionary dictionary];
    spec[(__bridge NSString *)kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder] = @YES;
    if (d->require_hw) {
        spec[(__bridge NSString *)kVTVideoDecoderSpecification_RequireHardwareAcceleratedVideoDecoder] = @YES;
    }

    OSType pixFmt = mrd_vt_pixel_format(d->pixel_fmt);
    NSDictionary *destAttrs = @{
        (__bridge NSString *)kCVPixelBufferPixelFormatTypeKey : @(pixFmt),
        (__bridge NSString *)kCVPixelBufferIOSurfacePropertiesKey : @{},
        (__bridge NSString *)kCVPixelBufferMetalCompatibilityKey : @YES,
    };

    VTDecompressionOutputCallbackRecord cb = { mrd_vt_output_cb, NULL };
    VTDecompressionSessionRef session = NULL;
    st = VTDecompressionSessionCreate(
        kCFAllocatorDefault,
        desc,
        (__bridge CFDictionaryRef)spec,
        (__bridge CFDictionaryRef)destAttrs,
        &cb,
        &session);
    if ((st != noErr || !session) && d->pixel_fmt == 1 && !d->require_hw) {
        // Fallback pixel format if 32BGRA surface allocation is declined by driver.
        NSDictionary *fallbackAttrs = @{
            (__bridge NSString *)kCVPixelBufferPixelFormatTypeKey : @(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange),
            (__bridge NSString *)kCVPixelBufferIOSurfacePropertiesKey : @{},
            (__bridge NSString *)kCVPixelBufferMetalCompatibilityKey : @YES,
        };
        st = VTDecompressionSessionCreate(
            kCFAllocatorDefault,
            desc,
            (__bridge CFDictionaryRef)spec,
            (__bridge CFDictionaryRef)fallbackAttrs,
            &cb,
            &session);
    }
    if (st != noErr || !session) {
        CFRelease(desc);
        mrd_vt_set_err_status(err_buf, err_cap, "VTDecompressionSessionCreate", st);
        return -1;
    }

    VTSessionSetProperty(session, kVTDecompressionPropertyKey_RealTime, kCFBooleanTrue);
    d->fmt_desc = desc;
    d->session = session;
    d->using_hw = mrd_vt_session_using_hw(session);
    return 0;
}

int mrd_vt_decoder_decode(void *handle,
                          const uint8_t *sample_data,
                          size_t sample_len,
                          int64_t pts_us,
                          void **out_pb,
                          uint32_t *out_w,
                          uint32_t *out_h,
                          int *out_using_hw,
                          char *err_buf,
                          size_t err_cap) {
    MrdVtDecoder *d = (MrdVtDecoder *)handle;
    if (out_pb) *out_pb = NULL;
    if (out_w) *out_w = 0;
    if (out_h) *out_h = 0;
    if (out_using_hw) *out_using_hw = 0;
    if (!d || !d->session || !d->fmt_desc) {
        mrd_vt_set_err(err_buf, err_cap, "decoder not configured");
        return -1;
    }
    if (!sample_data || sample_len == 0) {
        return 0;
    }

    CMBlockBufferRef block = NULL;
    OSStatus st = CMBlockBufferCreateWithMemoryBlock(
        kCFAllocatorDefault,
        NULL,
        sample_len,
        kCFAllocatorDefault,
        NULL,
        0,
        sample_len,
        kCMBlockBufferAssureMemoryNowFlag,
        &block);
    if (st != noErr || !block) {
        mrd_vt_set_err_status(err_buf, err_cap, "CMBlockBufferCreate", st);
        return -1;
    }
    st = CMBlockBufferReplaceDataBytes(sample_data, block, 0, sample_len);
    if (st != noErr) {
        CFRelease(block);
        mrd_vt_set_err_status(err_buf, err_cap, "CMBlockBufferReplaceDataBytes", st);
        return -1;
    }

    CMSampleTimingInfo timing;
    timing.duration = kCMTimeInvalid;
    timing.presentationTimeStamp = CMTimeMake(pts_us, 1000000);
    timing.decodeTimeStamp = kCMTimeInvalid;
    size_t sampleSize = sample_len;
    CMSampleBufferRef sb = NULL;
    st = CMSampleBufferCreateReady(
        kCFAllocatorDefault,
        block,
        d->fmt_desc,
        1,
        1,
        &timing,
        1,
        &sampleSize,
        &sb);
    CFRelease(block);
    if (st != noErr || !sb) {
        mrd_vt_set_err_status(err_buf, err_cap, "CMSampleBufferCreateReady", st);
        return -1;
    }

    MrdVtFrameOut frameOut = { NULL, noErr, 0, 0, false };
    VTDecodeInfoFlags infoFlags = 0;
    // Synchronous decode (flags = 0) guarantees immediate frame delivery and bounded latency.
    st = VTDecompressionSessionDecodeFrame(d->session, sb, 0, &frameOut, &infoFlags);
    CFRelease(sb);
    if (st != noErr) {
        if (frameOut.pixel_buffer) {
            CVPixelBufferRelease(frameOut.pixel_buffer);
        }
        mrd_vt_set_err_status(err_buf, err_cap, "VTDecompressionSessionDecodeFrame", st);
        return -1;
    }
    if (frameOut.status != noErr) {
        if (frameOut.pixel_buffer) {
            CVPixelBufferRelease(frameOut.pixel_buffer);
        }
        mrd_vt_set_err_status(err_buf, err_cap, "VT callback", frameOut.status);
        return -1;
    }
    if (!frameOut.got_frame || !frameOut.pixel_buffer) {
        return 0;
    }
    if (out_pb) {
        *out_pb = (void *)frameOut.pixel_buffer; // ownership transferred to caller
    } else {
        CVPixelBufferRelease(frameOut.pixel_buffer);
    }
    if (out_w) *out_w = frameOut.width;
    if (out_h) *out_h = frameOut.height;
    if (out_using_hw) *out_using_hw = d->using_hw ? 1 : 0;
    return 1;
}

void mrd_cv_pixel_buffer_release(void *pb) {
    if (pb) {
        CVPixelBufferRelease((CVPixelBufferRef)pb);
    }
}

int mrd_vt_probe_hevc_static(int require_hw,
                             int pixel_fmt,
                             const uint8_t *const *ps_ptrs,
                             const size_t *ps_lens,
                             size_t ps_count,
                             const uint8_t *sample_data,
                             size_t sample_len,
                             double *out_ms,
                             int *out_using_hw,
                             char *err_buf,
                             size_t err_cap) {
    if (out_ms) *out_ms = 0.0;
    if (out_using_hw) *out_using_hw = 0;
    void *dec = mrd_vt_decoder_create(1, pixel_fmt, require_hw);
    if (!dec) {
        mrd_vt_set_err(err_buf, err_cap, "alloc failed");
        return -1;
    }
    if (mrd_vt_decoder_configure(dec, ps_ptrs, ps_lens, ps_count, err_buf, err_cap) != 0) {
        mrd_vt_decoder_destroy(dec);
        return -1;
    }
    double t0 = mrd_vt_now_ms();
    void *pb = NULL;
    uint32_t w = 0, h = 0;
    int hw = 0;
    int rc = mrd_vt_decoder_decode(dec, sample_data, sample_len, 0, &pb, &w, &h, &hw, err_buf, err_cap);
    double elapsed = mrd_vt_now_ms() - t0;
    if (pb) {
        mrd_cv_pixel_buffer_release(pb);
    }
    if (out_ms) *out_ms = elapsed;
    if (out_using_hw) *out_using_hw = hw;
    mrd_vt_decoder_destroy(dec);
    if (rc != 1) {
        if (rc == 0) {
            mrd_vt_set_err(err_buf, err_cap, "no frame produced");
        }
        return -1;
    }
    if (require_hw && !hw) {
        mrd_vt_set_err(err_buf, err_cap, "decoder did not use hardware acceleration");
        return -1;
    }
    return 0;
}

int mrd_vt_pixel_buffer_to_png(void *pb_raw, const char *dest_path, char *err_buf, size_t err_cap) {
    if (!pb_raw || !dest_path) {
        mrd_vt_set_err(err_buf, err_cap, "invalid arguments");
        return -1;
    }
    @autoreleasepool {
        CVPixelBufferRef pb = (CVPixelBufferRef)pb_raw;
        CGImageRef cgImg = NULL;
        OSStatus st = VTCreateCGImageFromCVPixelBuffer(pb, NULL, &cgImg);
        if (st != noErr || !cgImg) {
            mrd_vt_set_err_status(err_buf, err_cap, "VTCreateCGImageFromCVPixelBuffer", st);
            return -1;
        }
        NSBitmapImageRep *rep = [[NSBitmapImageRep alloc] initWithCGImage:cgImg];
        CGImageRelease(cgImg);
        if (!rep) {
            mrd_vt_set_err(err_buf, err_cap, "NSBitmapImageRep init failed");
            return -1;
        }
        NSData *png = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
        if (!png || png.length == 0) {
            mrd_vt_set_err(err_buf, err_cap, "PNG encoding failed");
            return -1;
        }
        NSString *path = [NSString stringWithUTF8String:dest_path];
        if (!path) {
            mrd_vt_set_err(err_buf, err_cap, "invalid UTF-8 destination path");
            return -1;
        }
        NSError *writeErr = nil;
        BOOL ok = [png writeToFile:path options:NSDataWritingAtomic error:&writeErr];
        if (!ok) {
            NSString *msg = writeErr ? [writeErr localizedDescription] : @"write failed";
            mrd_vt_set_err(err_buf, err_cap, [msg UTF8String]);
            return -1;
        }
        return 0;
    }
}
