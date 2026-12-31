// MobiHop macOS Native Viewer (AppKit + Metal CAMetalLayer + NSCursor + NSTextInputClient).
// Compiled by build.rs with `-fobjc-arc`. Runs on Thread 0 inside the isolated
// `--macos-viewer <unix-sock>` subprocess spawned by `mobihop-rd-host`.

#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <QuartzCore/QuartzCore.h>
#import <VideoToolbox/VideoToolbox.h>
#import <objc/runtime.h>

#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    void *user_data;
    void (*on_ready)(void *user_data, int local_hdr, double max_edr);
    void (*on_mouse_move)(void *user_data, double x, double y, double area_w, double area_h);
    void (*on_mouse_move_rel)(void *user_data, double dx, double dy);
    void (*on_mouse_button)(void *user_data, int button, int down);
    void (*on_mouse_wheel)(void *user_data, double dx, double dy, int smooth);
    void (*on_key)(void *user_data, uint16_t vk, int down, uint64_t flags);
    void (*on_text)(void *user_data, const char *utf8);
    void (*on_action)(void *user_data, const char *action_json);
    void (*on_window_closed)(void *user_data);
} MrdMacCallbacks;

extern int mrd_vt_pixel_buffer_to_png(void *pb_raw, const char *dest_path, char *err_buf, size_t err_cap);

static NSColor *mrd_color_rgba(uint8_t r, uint8_t g, uint8_t b, CGFloat a) {
    return [NSColor colorWithSRGBRed:(CGFloat)r / 255.0
                               green:(CGFloat)g / 255.0
                                blue:(CGFloat)b / 255.0
                               alpha:a];
}

static const CGFloat MRD_TOOLBAR_H = 40.0;

static void mrd_emit_action_dict(MrdMacCallbacks *cbs, NSDictionary *dict) {
    if (!cbs || !cbs->on_action || !dict) {
        return;
    }
    NSError *err = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:dict options:0 error:&err];
    if (!data || err) {
        return;
    }
    NSString *s = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    if (s) {
        cbs->on_action(cbs->user_data, [s UTF8String]);
    }
}

static double mrd_viewport_clamp(double v, double lo, double hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static void mrd_plan_viewport(double aw,
                              double ah,
                              double vw,
                              double vh,
                              int mode,
                              int zoom_pct,
                              double pan_x,
                              double pan_y,
                              CGRect *out_dst) {
    aw = fmax(aw, 1.0);
    ah = fmax(ah, 1.0);
    vw = fmax(vw, 1.0);
    vh = fmax(vh, 1.0);
    double zoom = mrd_viewport_clamp((double)zoom_pct, 100.0, 200.0) / 100.0;
    pan_x = mrd_viewport_clamp(pan_x, 0.0, 1.0);
    pan_y = mrd_viewport_clamp(pan_y, 0.0, 1.0);

    double draw_w, draw_h;
    if (mode == 1) {
        double s = fmax(aw / vw, ah / vh) * zoom;
        draw_w = vw * s;
        draw_h = vh * s;
    } else if (mode == 2) {
        draw_w = vw * zoom;
        draw_h = vh * zoom;
    } else {
        double s = fmin(aw / vw, ah / vh) * zoom;
        draw_w = vw * s;
        draw_h = vh * s;
    }
    double left = (draw_w <= aw) ? (aw - draw_w) * 0.5 : -(draw_w - aw) * pan_x;
    double top = (draw_h <= ah) ? (ah - draw_h) * 0.5 : -(draw_h - ah) * pan_y;
    if (out_dst) {
        *out_dst = CGRectMake(left, top, draw_w, draw_h);
    }
}

// ---------------------------------------------------------------------------
// Cursor Cache (LRU max 32 NSCursor instances)
// ---------------------------------------------------------------------------

@interface MrdCursorCache : NSObject
@property(nonatomic, assign) BOOL hasRemoteCursor;
@property(nonatomic, assign) BOOL visible;
@property(nonatomic, strong) NSCursor *activeCursor;
@property(nonatomic, strong) NSMutableDictionary<NSNumber *, NSCursor *> *cache;
@property(nonatomic, strong) NSMutableArray<NSNumber *> *order;
- (void)applyVisible:(BOOL)visible
                hash:(uint64_t)hash
               width:(uint32_t)w
              height:(uint32_t)h
                hotX:(int32_t)hotX
                hotY:(int32_t)hotY
                rgba:(const uint8_t *)rgba
             rgbaLen:(size_t)rgbaLen;
@end

@implementation MrdCursorCache

- (instancetype)init {
    self = [super init];
    if (self) {
        _visible = YES;
        _cache = [NSMutableDictionary dictionary];
        _order = [NSMutableArray array];
    }
    return self;
}

- (void)applyVisible:(BOOL)visible
                hash:(uint64_t)hash
               width:(uint32_t)w
              height:(uint32_t)h
                hotX:(int32_t)hotX
                hotY:(int32_t)hotY
                rgba:(const uint8_t *)rgba
             rgbaLen:(size_t)rgbaLen {
    self.hasRemoteCursor = YES;
    self.visible = visible;
    NSNumber *key = @(hash);
    if (rgba && w > 0 && h > 0 && w <= 256 && h <= 256 &&
        rgbaLen == (size_t)w * (size_t)h * 4 && !self.cache[key]) {
        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        CFDataRef data = CFDataCreate(kCFAllocatorDefault, rgba, (CFIndex)rgbaLen);
        CGDataProviderRef provider = data ? CGDataProviderCreateWithCFData(data) : NULL;
        CGImageRef cgImg = provider
            ? CGImageCreate(w, h, 8, 32, (size_t)w * 4, cs,
                            kCGBitmapByteOrderDefault | kCGImageAlphaLast,
                            provider, NULL, false, kCGRenderingIntentDefault)
            : NULL;
        if (cgImg) {
            NSImage *nsImg = [[NSImage alloc] initWithCGImage:cgImg size:NSMakeSize(w, h)];
            NSPoint hot = NSMakePoint(fmax(0.0, fmin((double)hotX, (double)(w - 1))),
                                      fmax(0.0, fmin((double)hotY, (double)(h - 1))));
            NSCursor *cur = [[NSCursor alloc] initWithImage:nsImg hotSpot:hot];
            if (cur) {
                if (self.cache.count >= 32 && self.order.count > 0) {
                    NSNumber *oldest = self.order.firstObject;
                    [self.order removeObjectAtIndex:0];
                    [self.cache removeObjectForKey:oldest];
                }
                self.cache[key] = cur;
                [self.order addObject:key];
            }
            CGImageRelease(cgImg);
        }
        if (provider) CGDataProviderRelease(provider);
        if (data) CFRelease(data);
        if (cs) CGColorSpaceRelease(cs);
    }
    if (hash != 0 && self.cache[key]) {
        self.activeCursor = self.cache[key];
    }
}

@end

// ---------------------------------------------------------------------------
// Click-through Translucent HUD Overlay
// ---------------------------------------------------------------------------

@interface MrdHudView : NSView
@property(nonatomic, assign) int hudMode; // 0=compact, 1=detail, 2=hidden
@property(nonatomic, assign) int hudCorner; // 0=top-left, 1=top-right, 2=bottom-left, 3=bottom-right
@property(nonatomic, assign) int hudOpacity; // 20..=100
@property(nonatomic, copy) NSString *summaryText;
@property(nonatomic, copy) NSString *detailText;
@property(nonatomic, copy) NSString *hintText;
@property(nonatomic, strong) NSTextField *hudLabel;
@property(nonatomic, strong) NSView *hudPill;
@property(nonatomic, strong) NSTextField *hintLabel;
@property(nonatomic, strong) NSView *hintPill;
@property(nonatomic, strong) NSTimer *hintTimer;
- (void)refreshLayout;
- (void)showHint:(NSString *)hint;
@end

@implementation MrdHudView

- (BOOL)isFlipped {
    return YES;
}

- (NSView *)hitTest:(NSPoint)point {
    (void)point;
    return nil; // completely click-through
}

- (instancetype)initWithFrame:(NSRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.wantsLayer = YES;
        _hudMode = 0;
        _hudCorner = 1; // top-right default
        _hudOpacity = 85;

        _hudPill = [[NSView alloc] initWithFrame:NSZeroRect];
        _hudPill.wantsLayer = YES;
        _hudPill.layer.backgroundColor = mrd_color_rgba(9, 13, 22, 0.88).CGColor;
        _hudPill.layer.borderColor = mrd_color_rgba(56, 189, 248, 0.28).CGColor;
        _hudPill.layer.borderWidth = 1.0;
        _hudPill.layer.cornerRadius = 8.0;
        _hudPill.alphaValue = 0.85;
        [self addSubview:_hudPill];

        _hudLabel = [NSTextField labelWithString:@"连接中…"];
        _hudLabel.font = [NSFont monospacedSystemFontOfSize:11.0 weight:NSFontWeightMedium];
        _hudLabel.textColor = mrd_color_rgba(226, 232, 240, 1.0);
        _hudLabel.alignment = NSTextAlignmentLeft;
        _hudLabel.lineBreakMode = NSLineBreakByWordWrapping;
        [_hudPill addSubview:_hudLabel];

        _hintPill = [[NSView alloc] initWithFrame:NSZeroRect];
        _hintPill.wantsLayer = YES;
        _hintPill.layer.backgroundColor = mrd_color_rgba(15, 23, 42, 0.92).CGColor;
        _hintPill.layer.borderColor = mrd_color_rgba(148, 163, 184, 0.28).CGColor;
        _hintPill.layer.borderWidth = 1.0;
        _hintPill.layer.cornerRadius = 7.0;
        _hintPill.hidden = YES;
        [self addSubview:_hintPill];

        _hintLabel = [NSTextField labelWithString:@""];
        _hintLabel.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightMedium];
        _hintLabel.textColor = mrd_color_rgba(226, 232, 240, 1.0);
        [_hintPill addSubview:_hintLabel];
    }
    return self;
}

- (void)showHint:(NSString *)hint {
    if (!hint || hint.length == 0 || [hint isEqualToString:self.hintText]) {
        return;
    }
    self.hintText = hint;
    self.hintLabel.stringValue = hint;
    self.hintPill.hidden = NO;
    [self.hintTimer invalidate];
    __weak MrdHudView *weakSelf = self;
    self.hintTimer = [NSTimer scheduledTimerWithTimeInterval:3.5
                                                     repeats:NO
                                                       block:^(NSTimer *t) {
        (void)t;
        weakSelf.hintPill.hidden = YES;
    }];
    [self refreshLayout];
}

- (void)refreshLayout {
    NSRect b = self.bounds;
    const CGFloat margin = 12.0;
    BOOL isLeft = (self.hudCorner == 0 || self.hudCorner == 2);
    BOOL isBottom = (self.hudCorner == 2 || self.hudCorner == 3);
    CGFloat op = mrd_viewport_clamp((double)self.hudOpacity, 20.0, 100.0) / 100.0;
    self.hudPill.alphaValue = op;

    if (self.hudMode == 2) {
        self.hudPill.hidden = YES;
    } else {
        NSString *text = (self.hudMode == 1 && self.detailText.length > 0)
            ? self.detailText
            : (self.summaryText.length > 0 ? self.summaryText : @"连接中…");
        self.hudLabel.stringValue = text;
        self.hudLabel.maximumNumberOfLines = (self.hudMode == 1) ? 4 : 1;
        NSSize fit = [text boundingRectWithSize:NSMakeSize(fmin(460.0, fmax(160.0, b.size.width - 40.0)), 140.0)
                                        options:NSStringDrawingUsesLineFragmentOrigin
                                     attributes:@{ NSFontAttributeName : self.hudLabel.font }].size;
        CGFloat pw = ceil(fit.width) + 20.0;
        CGFloat ph = ceil(fit.height) + 12.0;
        CGFloat px = isLeft ? margin : fmax(margin, b.size.width - pw - margin);
        CGFloat py = isBottom ? fmax(margin, b.size.height - ph - margin) : margin;
        self.hudPill.frame = NSMakeRect(px, py, pw, ph);
        self.hudLabel.frame = NSMakeRect(10.0, 6.0, ceil(fit.width) + 2.0, ceil(fit.height) + 2.0);
        self.hudPill.hidden = NO;
    }

    if (!self.hintPill.hidden && self.hintText.length > 0) {
        NSSize fit = [self.hintText boundingRectWithSize:NSMakeSize(fmin(520.0, fmax(160.0, b.size.width - 40.0)), 80.0)
                                                 options:NSStringDrawingUsesLineFragmentOrigin
                                              attributes:@{ NSFontAttributeName : self.hintLabel.font }].size;
        CGFloat hw = ceil(fit.width) + 22.0;
        CGFloat hh = ceil(fit.height) + 12.0;
        CGFloat hx = isLeft ? margin : fmax(margin, b.size.width - hw - margin);
        CGFloat hy;
        if (isBottom) {
            CGFloat baseBottom = self.hudPill.hidden ? (b.size.height - margin) : (self.hudPill.frame.origin.y - 8.0);
            hy = fmax(margin, baseBottom - hh);
        } else {
            hy = self.hudPill.hidden ? margin : (NSMaxY(self.hudPill.frame) + 8.0);
        }
        self.hintPill.frame = NSMakeRect(hx, hy, hw, hh);
        self.hintLabel.frame = NSMakeRect(11.0, 6.0, ceil(fit.width) + 2.0, ceil(fit.height) + 2.0);
    }
}

- (void)resizeSubviewsWithOldSize:(NSSize)oldSize {
    (void)oldSize;
    [self refreshLayout];
}

@end

// ---------------------------------------------------------------------------
// Video Surface View (Zero-copy Metal CAMetalLayer + CGImage Fallback)
// ---------------------------------------------------------------------------

typedef struct {
    int32_t color_space; // 0=BT.709, 1=BT.2020 PQ, 2=BT.2020 HLG
    int32_t full_range;  // 0=video range, 1=full range
} MrdYuvUniforms;

static NSString *const MRD_METAL_SHADER_SRC = @
"#include <metal_stdlib>\n"
"using namespace metal;\n"
"struct VOut { float4 pos [[position]]; float2 uv; };\n"
"struct YuvUniforms { int color_space; int full_range; };\n"
"vertex VOut v_main(uint vid [[vertex_id]]) {\n"
"    float2 pos[4] = { float2(-1.0, -1.0), float2(1.0, -1.0), float2(-1.0, 1.0), float2(1.0, 1.0) };\n"
"    float2 uv[4]  = { float2(0.0, 1.0),   float2(1.0, 1.0),  float2(0.0, 0.0),  float2(1.0, 0.0) };\n"
"    VOut o;\n"
"    o.pos = float4(pos[vid], 0.0, 1.0);\n"
"    o.uv = uv[vid];\n"
"    return o;\n"
"}\n"
"static float3 yuv_to_rgb(float y, float2 uv, constant YuvUniforms &u, bool is_10bit) {\n"
"    float yf, cb, cr;\n"
"    if (u.full_range != 0) {\n"
"        yf = y;\n"
"        cb = uv.x - 0.5;\n"
"        cr = uv.y - 0.5;\n"
"    } else if (is_10bit) {\n"
"        yf = (y - (4096.0 / 65535.0)) * (65535.0 / 56064.0);\n"
"        cb = (uv.x - (32768.0 / 65535.0)) * (65535.0 / 57344.0);\n"
"        cr = (uv.y - (32768.0 / 65535.0)) * (65535.0 / 57344.0);\n"
"    } else {\n"
"        yf = (y - (16.0 / 255.0)) * (255.0 / 219.0);\n"
"        cb = (uv.x - (128.0 / 255.0)) * (255.0 / 224.0);\n"
"        cr = (uv.y - (128.0 / 255.0)) * (255.0 / 224.0);\n"
"    }\n"
"    float3 rgb;\n"
"    if (u.color_space == 1 || u.color_space == 2) {\n"
"        rgb.r = yf + 1.4746 * cr;\n"
"        rgb.g = yf - 0.164553 * cb - 0.571353 * cr;\n"
"        rgb.b = yf + 1.8814 * cb;\n"
"    } else {\n"
"        rgb.r = yf + 1.5748 * cr;\n"
"        rgb.g = yf - 0.187324 * cb - 0.468124 * cr;\n"
"        rgb.b = yf + 1.8556 * cb;\n"
"    }\n"
"    return clamp(rgb, 0.0, 1.0);\n"
"}\n"
"fragment float4 f_nv12(VOut in [[stage_in]],\n"
"                       texture2d<float> texY [[texture(0)]],\n"
"                       texture2d<float> texUV [[texture(1)]],\n"
"                       constant YuvUniforms &u [[buffer(0)]]) {\n"
"    constexpr sampler s(mag_filter::linear, min_filter::linear, address::clamp_to_edge);\n"
"    float y = texY.sample(s, in.uv).r;\n"
"    float2 uv = texUV.sample(s, in.uv).rg;\n"
"    return float4(yuv_to_rgb(y, uv, u, false), 1.0);\n"
"}\n"
"fragment float4 f_p010(VOut in [[stage_in]],\n"
"                       texture2d<float> texY [[texture(0)]],\n"
"                       texture2d<float> texUV [[texture(1)]],\n"
"                       constant YuvUniforms &u [[buffer(0)]]) {\n"
"    constexpr sampler s(mag_filter::linear, min_filter::linear, address::clamp_to_edge);\n"
"    float y = texY.sample(s, in.uv).r;\n"
"    float2 uv = texUV.sample(s, in.uv).rg;\n"
"    return float4(yuv_to_rgb(y, uv, u, true), 1.0);\n"
"}\n"
"fragment float4 f_bgra(VOut in [[stage_in]],\n"
"                       texture2d<float> texBgra [[texture(0)]]) {\n"
"    constexpr sampler s(mag_filter::linear, min_filter::linear, address::clamp_to_edge);\n"
"    float4 c = texBgra.sample(s, in.uv);\n"
"    return float4(c.rgb, 1.0);\n"
"}\n";

@interface MrdVideoView : NSView <NSTextInputClient> {
    @public
    MrdMacCallbacks *_cbs;
    pthread_mutex_t _pbMutex;
    pthread_mutex_t _renderMutex;
    CVPixelBufferRef _latestPb;
    uint32_t _videoW;
    uint32_t _videoH;
    uint32_t _targetDrawableW;
    uint32_t _targetDrawableH;
    uint32_t _curDrawableW;
    uint32_t _curDrawableH;
    int _curHdrMode; // 0=sdr, 1=pq, 2=hlg
    BOOL _localHdr;
    uint64_t _mtlFrameCount;
    int _viewportMode; // 0=fit, 1=fill, 2=actual
    int _zoomPct;
    double _panX;
    double _panY;
    BOOL _relativeMouse;
    BOOL _remoteIme;
    BOOL _cursorHiddenByRel;
    NSMutableAttributedString *_markedText;
    NSRange _markedRange;
    NSRange _selectedRange;
    uint64_t _prevModifiers;
    id<MTLDevice> _mtlDevice;
    id<MTLCommandQueue> _mtlQueue;
    CVMetalTextureCacheRef _mtlTexCache;
    id<MTLRenderPipelineState> _psoNv12Sdr;
    id<MTLRenderPipelineState> _psoP010Sdr;
    id<MTLRenderPipelineState> _psoBgraSdr;
    id<MTLRenderPipelineState> _psoNv12Hdr;
    id<MTLRenderPipelineState> _psoP010Hdr;
    id<MTLRenderPipelineState> _psoBgraHdr;
    CGColorSpaceRef _csSrgb;
    CGColorSpaceRef _csPq;
    CGColorSpaceRef _csHlg;
    BOOL _metalReady;
}
@property(nonatomic, strong) CAMetalLayer *metalLayer;
@property(nonatomic, strong) CALayer *fallbackLayer;
@property(nonatomic, strong) MrdCursorCache *cursorCache;
@property(nonatomic, assign) CGRect videoDstRect;
@property(nonatomic, strong) NSTrackingArea *trackingArea;
- (void)updateDisplayLayerFrame;
- (void)setRelativeMouse:(BOOL)rel;
- (const char *)presenterBackend;
- (int)presentPixelBuffer:(CVPixelBufferRef)pb
                    width:(uint32_t)w
                   height:(uint32_t)h
               colorSpace:(int)cs
                hdrActive:(BOOL)hdr;
- (int)saveLatestScreenshotToPath:(const char *)destPath errBuf:(char *)errBuf errCap:(size_t)errCap;
- (void)releaseAllModifiers;
@end

@implementation MrdVideoView

- (BOOL)isFlipped {
    return YES;
}

- (BOOL)acceptsFirstResponder {
    return YES;
}

- (BOOL)acceptsFirstMouse:(NSEvent *)event {
    (void)event;
    return YES;
}

- (id<MTLRenderPipelineState>)buildPipelineWithLibrary:(id<MTLLibrary>)lib
                                              vertName:(NSString *)vertName
                                              fragName:(NSString *)fragName
                                           pixelFormat:(MTLPixelFormat)fmt {
    MTLRenderPipelineDescriptor *desc = [[MTLRenderPipelineDescriptor alloc] init];
    desc.vertexFunction = [lib newFunctionWithName:vertName];
    desc.fragmentFunction = [lib newFunctionWithName:fragName];
    desc.colorAttachments[0].pixelFormat = fmt;
    if (!desc.vertexFunction || !desc.fragmentFunction) {
        return nil;
    }
    NSError *err = nil;
    id<MTLRenderPipelineState> pso = [_mtlDevice newRenderPipelineStateWithDescriptor:desc error:&err];
    if (!pso || err) {
        fprintf(stderr, "[rd-mac-viewer] metal pipeline %s failed: %s\n",
                [fragName UTF8String], err ? [[err localizedDescription] UTF8String] : "unknown");
        return nil;
    }
    return pso;
}

- (void)initMetalPresenter {
    _csSrgb = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    _csPq = CGColorSpaceCreateWithName(kCGColorSpaceITUR_2100_PQ);
    _csHlg = CGColorSpaceCreateWithName(kCGColorSpaceITUR_2100_HLG);

    _mtlDevice = MTLCreateSystemDefaultDevice();
    if (!_mtlDevice) {
        fprintf(stderr, "[rd-mac-viewer] no Metal device; falling back to CGImage layer\n");
        return;
    }
    _mtlQueue = [_mtlDevice newCommandQueue];
    if (!_mtlQueue) {
        fprintf(stderr, "[rd-mac-viewer] failed to create Metal command queue\n");
        return;
    }
    CVReturn cvr = CVMetalTextureCacheCreate(kCFAllocatorDefault, NULL, _mtlDevice, NULL, &_mtlTexCache);
    if (cvr != kCVReturnSuccess || !_mtlTexCache) {
        fprintf(stderr, "[rd-mac-viewer] CVMetalTextureCacheCreate failed: %d\n", (int)cvr);
        return;
    }
    NSError *err = nil;
    id<MTLLibrary> lib = [_mtlDevice newLibraryWithSource:MRD_METAL_SHADER_SRC options:nil error:&err];
    if (!lib || err) {
        fprintf(stderr, "[rd-mac-viewer] metal shader compile failed: %s\n",
                err ? [[err localizedDescription] UTF8String] : "unknown");
        return;
    }
    _psoNv12Sdr = [self buildPipelineWithLibrary:lib vertName:@"v_main" fragName:@"f_nv12" pixelFormat:MTLPixelFormatBGRA8Unorm];
    _psoP010Sdr = [self buildPipelineWithLibrary:lib vertName:@"v_main" fragName:@"f_p010" pixelFormat:MTLPixelFormatBGRA8Unorm];
    _psoBgraSdr = [self buildPipelineWithLibrary:lib vertName:@"v_main" fragName:@"f_bgra" pixelFormat:MTLPixelFormatBGRA8Unorm];
    _psoNv12Hdr = [self buildPipelineWithLibrary:lib vertName:@"v_main" fragName:@"f_nv12" pixelFormat:MTLPixelFormatRGBA16Float];
    _psoP010Hdr = [self buildPipelineWithLibrary:lib vertName:@"v_main" fragName:@"f_p010" pixelFormat:MTLPixelFormatRGBA16Float];
    _psoBgraHdr = [self buildPipelineWithLibrary:lib vertName:@"v_main" fragName:@"f_bgra" pixelFormat:MTLPixelFormatRGBA16Float];
    if (!_psoNv12Sdr || !_psoP010Sdr || !_psoBgraSdr) {
        return;
    }

    _metalLayer = [CAMetalLayer layer];
    _metalLayer.device = _mtlDevice;
    _metalLayer.pixelFormat = MTLPixelFormatBGRA8Unorm;
    _metalLayer.framebufferOnly = YES;
    _metalLayer.presentsWithTransaction = NO;
    _metalLayer.opaque = YES;
    if (_csSrgb) {
        _metalLayer.colorspace = _csSrgb;
    }
    if ([_metalLayer respondsToSelector:@selector(setDisplaySyncEnabled:)]) {
        _metalLayer.displaySyncEnabled = NO;
    }
    _metalLayer.backgroundColor = [NSColor blackColor].CGColor;
    _metalLayer.actions = @{
        @"bounds" : [NSNull null],
        @"position" : [NSNull null],
        @"frame" : [NSNull null],
        @"contents" : [NSNull null],
    };
    [self.layer addSublayer:_metalLayer];
    _metalReady = YES;
}

- (const char *)presenterBackend {
    return _metalReady ? "metal" : "cgimage";
}

- (instancetype)initWithFrame:(NSRect)frame callbacks:(MrdMacCallbacks *)cbs {
    self = [super initWithFrame:frame];
    if (self) {
        _cbs = cbs;
        pthread_mutex_init(&_pbMutex, NULL);
        pthread_mutex_init(&_renderMutex, NULL);
        _videoW = 1920;
        _videoH = 1080;
        _viewportMode = 0;
        _zoomPct = 100;
        _panX = 0.5;
        _panY = 0.5;
        _markedText = [[NSMutableAttributedString alloc] init];
        _markedRange = NSMakeRange(NSNotFound, 0);
        _selectedRange = NSMakeRange(0, 0);
        _cursorCache = [[MrdCursorCache alloc] init];

        self.wantsLayer = YES;
        self.layer.backgroundColor = [NSColor blackColor].CGColor;
        self.layer.masksToBounds = YES;

        [self initMetalPresenter];

        _fallbackLayer = [CALayer layer];
        _fallbackLayer.backgroundColor = [NSColor blackColor].CGColor;
        _fallbackLayer.contentsGravity = kCAGravityResize;
        _fallbackLayer.actions = @{
            @"bounds" : [NSNull null],
            @"position" : [NSNull null],
            @"frame" : [NSNull null],
            @"contents" : [NSNull null],
        };
        _fallbackLayer.hidden = _metalReady;
        [self.layer addSublayer:_fallbackLayer];

        [self updateDisplayLayerFrame];
        [self registerForDraggedTypes:@[ NSPasteboardTypeFileURL ]];
    }
    return self;
}

- (void)dealloc {
    pthread_mutex_lock(&_pbMutex);
    if (_latestPb) {
        CVPixelBufferRelease(_latestPb);
        _latestPb = NULL;
    }
    pthread_mutex_unlock(&_pbMutex);
    pthread_mutex_lock(&_renderMutex);
    if (_mtlTexCache) {
        CFRelease(_mtlTexCache);
        _mtlTexCache = NULL;
    }
    if (_csSrgb) {
        CGColorSpaceRelease(_csSrgb);
        _csSrgb = NULL;
    }
    if (_csPq) {
        CGColorSpaceRelease(_csPq);
        _csPq = NULL;
    }
    if (_csHlg) {
        CGColorSpaceRelease(_csHlg);
        _csHlg = NULL;
    }
    pthread_mutex_unlock(&_renderMutex);
    pthread_mutex_destroy(&_pbMutex);
    pthread_mutex_destroy(&_renderMutex);
}

- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if (self.trackingArea) {
        [self removeTrackingArea:self.trackingArea];
    }
    NSTrackingAreaOptions opts = NSTrackingMouseEnteredAndExited |
                                 NSTrackingMouseMoved |
                                 NSTrackingActiveInKeyWindow |
                                 NSTrackingCursorUpdate;
    self.trackingArea = [[NSTrackingArea alloc] initWithRect:self.bounds
                                                     options:opts
                                                       owner:self
                                                    userInfo:nil];
    [self addTrackingArea:self.trackingArea];
}

- (void)layout {
    [super layout];
    [self updateDisplayLayerFrame];
}

- (void)viewDidChangeBackingProperties {
    [super viewDidChangeBackingProperties];
    [self updateDisplayLayerFrame];
}

- (void)updateDisplayLayerFrame {
    CGRect dst = CGRectZero;
    NSRect b = self.bounds;
    mrd_plan_viewport(b.size.width, b.size.height, _videoW, _videoH,
                      _viewportMode, _zoomPct, _panX, _panY, &dst);
    self.videoDstRect = dst;
    CGFloat scale = self.window ? self.window.backingScaleFactor : 1.0;
    if (scale <= 0.0) {
        scale = 1.0;
    }
    uint32_t dw = (uint32_t)fmax(1.0, round(dst.size.width * scale));
    uint32_t dh = (uint32_t)fmax(1.0, round(dst.size.height * scale));
    pthread_mutex_lock(&_renderMutex);
    _targetDrawableW = dw;
    _targetDrawableH = dh;
    pthread_mutex_unlock(&_renderMutex);
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    if (_metalLayer) {
        _metalLayer.frame = dst;
        _metalLayer.contentsScale = scale;
    }
    if (_fallbackLayer) {
        _fallbackLayer.frame = dst;
        _fallbackLayer.contentsScale = scale;
    }
    [CATransaction commit];
}

- (void)setRelativeMouse:(BOOL)rel {
    if (_relativeMouse == rel) {
        return;
    }
    _relativeMouse = rel;
    if (rel) {
        CGAssociateMouseAndMouseCursorPosition(false);
        if (!_cursorHiddenByRel) {
            [NSCursor hide];
            _cursorHiddenByRel = YES;
        }
    } else {
        CGAssociateMouseAndMouseCursorPosition(true);
        if (_cursorHiddenByRel) {
            [NSCursor unhide];
            _cursorHiddenByRel = NO;
        }
    }
    [self.window invalidateCursorRectsForView:self];
}

- (void)cursorUpdate:(NSEvent *)event {
    (void)event;
    if (_relativeMouse) {
        return;
    }
    if (self.cursorCache.hasRemoteCursor && !self.cursorCache.visible) {
        [[NSCursor arrowCursor] set];
    } else if (self.cursorCache.activeCursor) {
        [self.cursorCache.activeCursor set];
    } else {
        [[NSCursor arrowCursor] set];
    }
}

- (void)forwardPointerEvent:(NSEvent *)event {
    if (!_cbs) {
        return;
    }
    if (_relativeMouse && _cbs->on_mouse_move_rel) {
        _cbs->on_mouse_move_rel(_cbs->user_data, event.deltaX, event.deltaY);
        return;
    }
    if (!_cbs->on_mouse_move) {
        return;
    }
    NSPoint p = [self convertPoint:event.locationInWindow fromView:nil];
    NSRect b = self.bounds;
    CGRect dst = self.videoDstRect;
    if (dst.size.width < 1.0 || dst.size.height < 1.0) {
        return;
    }
    // Pan update when zoomed in and pointer moves smoothly.
    double nx = mrd_viewport_clamp((p.x - dst.origin.x) / dst.size.width, 0.0, 1.0);
    double ny = mrd_viewport_clamp((p.y - dst.origin.y) / dst.size.height, 0.0, 1.0);
    if (_zoomPct > 100 && b.size.width > 1.0 && b.size.height > 1.0) {
        // Adjust norm coordinates back to full frame when panning.
        _cbs->on_mouse_move(_cbs->user_data, nx, ny, b.size.width, b.size.height);
    } else {
        _cbs->on_mouse_move(_cbs->user_data, nx, ny, b.size.width, b.size.height);
    }
}

- (void)mouseMoved:(NSEvent *)event {
    [self forwardPointerEvent:event];
}

- (void)mouseDragged:(NSEvent *)event {
    [self forwardPointerEvent:event];
}

- (void)rightMouseDragged:(NSEvent *)event {
    [self forwardPointerEvent:event];
}

- (void)otherMouseDragged:(NSEvent *)event {
    [self forwardPointerEvent:event];
}

- (void)mouseDown:(NSEvent *)event {
    [self.window makeFirstResponder:self];
    [self forwardPointerEvent:event];
    if (_cbs && _cbs->on_mouse_button) _cbs->on_mouse_button(_cbs->user_data, 0, 1);
}

- (void)mouseUp:(NSEvent *)event {
    [self forwardPointerEvent:event];
    if (_cbs && _cbs->on_mouse_button) _cbs->on_mouse_button(_cbs->user_data, 0, 0);
}

- (void)rightMouseDown:(NSEvent *)event {
    [self.window makeFirstResponder:self];
    [self forwardPointerEvent:event];
    if (_cbs && _cbs->on_mouse_button) _cbs->on_mouse_button(_cbs->user_data, 1, 1);
}

- (void)rightMouseUp:(NSEvent *)event {
    [self forwardPointerEvent:event];
    if (_cbs && _cbs->on_mouse_button) _cbs->on_mouse_button(_cbs->user_data, 1, 0);
}

- (void)otherMouseDown:(NSEvent *)event {
    [self.window makeFirstResponder:self];
    [self forwardPointerEvent:event];
    int btn = (event.buttonNumber == 2) ? 2 : (event.buttonNumber == 3 ? 3 : 4);
    if (_cbs && _cbs->on_mouse_button) _cbs->on_mouse_button(_cbs->user_data, btn, 1);
}

- (void)otherMouseUp:(NSEvent *)event {
    [self forwardPointerEvent:event];
    int btn = (event.buttonNumber == 2) ? 2 : (event.buttonNumber == 3 ? 3 : 4);
    if (_cbs && _cbs->on_mouse_button) _cbs->on_mouse_button(_cbs->user_data, btn, 0);
}

- (void)scrollWheel:(NSEvent *)event {
    if (!_cbs || !_cbs->on_mouse_wheel) {
        return;
    }
    int smooth = event.hasPreciseScrollingDeltas ? 1 : 0;
    double dx = 0.0;
    double dy = 0.0;
    if (smooth) {
        // Align with Windows/browser CSS px convention (100px = 1 notch, +dy=down, +dx=right).
        dx = -event.scrollingDeltaX * 1.5;
        dy = -event.scrollingDeltaY * 1.5;
    } else {
        // Discrete mouse wheel: prefer exact integer physical notches so slow spins never stall.
        CGEventRef cg = event.CGEvent;
        int64_t vy = cg ? CGEventGetIntegerValueField(cg, kCGScrollWheelEventDeltaAxis1) : 0;
        int64_t hx = cg ? CGEventGetIntegerValueField(cg, kCGScrollWheelEventDeltaAxis2) : 0;
        if (vy != 0) {
            dy = (double)vy * 120.0;
        } else if (event.scrollingDeltaY != 0.0) {
            dy = copysign(fmax(1.0, fabs(event.scrollingDeltaY)), event.scrollingDeltaY) * 120.0;
        }
        if (hx != 0) {
            dx = -(double)hx * 120.0;
        } else if (event.scrollingDeltaX != 0.0) {
            dx = -copysign(fmax(1.0, fabs(event.scrollingDeltaX)), event.scrollingDeltaX) * 120.0;
        }
    }
    if (dx == 0.0 && dy == 0.0) {
        return;
    }
    _cbs->on_mouse_wheel(_cbs->user_data, dx, dy, smooth);
}

- (void)keyDown:(NSEvent *)event {
    if (_relativeMouse) {
        NSEventModifierFlags mod = event.modifierFlags;
        if ((mod & NSEventModifierFlagControl) && (mod & NSEventModifierFlagOption)) {
            [self setRelativeMouse:NO];
            mrd_emit_action_dict(_cbs, @{ @"type" : @"mouse_mode_changed", @"relative" : @NO });
            return;
        }
    }
    if (!_remoteIme && self.inputContext) {
        // Let macOS IME handle composition first; non-text commands fall through to doCommandBySelector:.
        NSArray<NSEvent *> *arr = @[ event ];
        (void)arr;
        if ([self.inputContext handleEvent:event]) {
            return;
        }
    }
    if (_cbs && _cbs->on_key) {
        _cbs->on_key(_cbs->user_data, event.keyCode, 1, (uint64_t)event.modifierFlags);
    }
}

- (void)keyUp:(NSEvent *)event {
    if (_cbs && _cbs->on_key) {
        _cbs->on_key(_cbs->user_data, event.keyCode, 0, (uint64_t)event.modifierFlags);
    }
}

- (void)flagsChanged:(NSEvent *)event {
    uint64_t cur = (uint64_t)event.modifierFlags;
    uint16_t kc = event.keyCode;
    uint64_t mask = 0;
    switch (kc) {
        case 0x38: case 0x3C: mask = NSEventModifierFlagShift; break;
        case 0x3B: case 0x3E: mask = NSEventModifierFlagControl; break;
        case 0x3A: case 0x3D: mask = NSEventModifierFlagOption; break;
        case 0x37: case 0x36: mask = NSEventModifierFlagCommand; break;
        case 0x39: mask = NSEventModifierFlagCapsLock; break;
        default: break;
    }
    int down = (mask != 0) ? (((cur & mask) != 0) ? 1 : 0) : (((cur & ~_prevModifiers) != 0) ? 1 : 0);
    _prevModifiers = cur;
    if (_cbs && _cbs->on_key) {
        _cbs->on_key(_cbs->user_data, kc, down, cur);
    }
}

- (void)releaseAllModifiers {
    _prevModifiers = 0;
}

// NSTextInputClient (local IME composition forwarding)
- (void)insertText:(id)string replacementRange:(NSRange)replacementRange {
    (void)replacementRange;
    NSString *s = [string isKindOfClass:[NSAttributedString class]]
        ? [(NSAttributedString *)string string]
        : (NSString *)string;
    [_markedText.mutableString setString:@""];
    _markedRange = NSMakeRange(NSNotFound, 0);
    if (!s || s.length == 0) {
        return;
    }
    NSEvent *ev = [NSApp currentEvent];
    // For single ASCII keys from physical keyboard, forward keyDown to preserve shortcuts & games.
    if (s.length == 1 && [s characterAtIndex:0] < 0x80 && ev && ev.type == NSEventTypeKeyDown) {
        if (_cbs && _cbs->on_key) {
            _cbs->on_key(_cbs->user_data, ev.keyCode, 1, (uint64_t)ev.modifierFlags);
        }
        return;
    }
    if (_cbs && _cbs->on_text) {
        _cbs->on_text(_cbs->user_data, [s UTF8String]);
    }
}

- (void)doCommandBySelector:(SEL)selector {
    (void)selector;
    NSEvent *ev = [NSApp currentEvent];
    if (ev && ev.type == NSEventTypeKeyDown && _cbs && _cbs->on_key) {
        _cbs->on_key(_cbs->user_data, ev.keyCode, 1, (uint64_t)ev.modifierFlags);
    }
}

- (void)setMarkedText:(id)string
        selectedRange:(NSRange)selectedRange
     replacementRange:(NSRange)replacementRange {
    (void)replacementRange;
    NSString *s = [string isKindOfClass:[NSAttributedString class]]
        ? [(NSAttributedString *)string string]
        : (NSString *)string;
    [_markedText.mutableString setString:(s ?: @"")];
    _markedRange = _markedText.length > 0 ? NSMakeRange(0, _markedText.length) : NSMakeRange(NSNotFound, 0);
    _selectedRange = selectedRange;
}

- (void)unmarkText {
    [_markedText.mutableString setString:@""];
    _markedRange = NSMakeRange(NSNotFound, 0);
}

- (NSRange)selectedRange { return _selectedRange; }
- (NSRange)markedRange { return _markedRange; }
- (BOOL)hasMarkedText { return _markedRange.location != NSNotFound && _markedRange.length > 0; }
- (NSAttributedString *)attributedSubstringForProposedRange:(NSRange)range actualRange:(NSRangePointer)actualRange {
    (void)range; (void)actualRange; return nil;
}
- (NSArray<NSAttributedStringKey> *)validAttributesForMarkedText { return @[]; }
- (NSRect)firstRectForCharacterRange:(NSRange)range actualRange:(NSRangePointer)actualRange {
    (void)range; (void)actualRange;
    NSPoint pt = [self.window convertPointToScreen:NSMakePoint(self.bounds.size.width * 0.5, 40.0)];
    return NSMakeRect(pt.x, pt.y, 1.0, 18.0);
}
- (NSUInteger)characterIndexForPoint:(NSPoint)point { (void)point; return NSNotFound; }

// Drag and drop file upload
- (NSDragOperation)draggingEntered:(id<NSDraggingInfo>)sender {
    (void)sender;
    return NSDragOperationCopy;
}

- (BOOL)performDragOperation:(id<NSDraggingInfo>)sender {
    NSPasteboard *pb = [sender draggingPasteboard];
    NSArray *urls = [pb readObjectsForClasses:@[ [NSURL class] ]
                                      options:@{ NSPasteboardURLReadingFileURLsOnlyKey : @YES }];
    if (!urls || urls.count == 0) {
        return NO;
    }
    NSMutableArray<NSString *> *paths = [NSMutableArray array];
    for (NSURL *url in urls) {
        if ([url isFileURL] && url.path.length > 0) {
            [paths addObject:url.path];
        }
    }
    if (paths.count == 0) {
        return NO;
    }
    mrd_emit_action_dict(_cbs, @{ @"type" : @"upload_files", @"paths" : paths });
    return YES;
}

// Zero-copy Metal CAMetalLayer presentation (with CGImage fallback)
- (int)presentViaCgImageFallback:(CVPixelBufferRef)pb {
    CGImageRef cgImg = NULL;
    OSStatus st = VTCreateCGImageFromCVPixelBuffer(pb, NULL, &cgImg);
    if (st != noErr || !cgImg) {
        return -1;
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        [CATransaction begin];
        [CATransaction setDisableActions:YES];
        if (self->_metalLayer) {
            self->_metalLayer.hidden = YES;
        }
        self->_fallbackLayer.hidden = NO;
        self->_fallbackLayer.contents = (__bridge id)cgImg;
        [CATransaction commit];
        CGImageRelease(cgImg);
    });
    return 0;
}

- (int)presentPixelBuffer:(CVPixelBufferRef)pb
                    width:(uint32_t)w
                   height:(uint32_t)h
               colorSpace:(int)cs
                hdrActive:(BOOL)hdr {
    if (!pb) {
        return -1;
    }
    @autoreleasepool {
        // Keep latest CVPixelBuffer retained for instant screenshot export.
        CVPixelBufferRetain(pb);
        pthread_mutex_lock(&_pbMutex);
        if (_latestPb) {
            CVPixelBufferRelease(_latestPb);
        }
        _latestPb = pb;
        pthread_mutex_unlock(&_pbMutex);

        if (w > 0 && h > 0 && (w != _videoW || h != _videoH)) {
            _videoW = w;
            _videoH = h;
            dispatch_async(dispatch_get_main_queue(), ^{
                [self updateDisplayLayerFrame];
            });
        }

        if (!_metalReady || !_mtlDevice || !_mtlQueue || !_mtlTexCache || !_metalLayer) {
            return [self presentViaCgImageFallback:pb];
        }

        OSType pixFmt = CVPixelBufferGetPixelFormatType(pb);
        BOOL isP010 = (pixFmt == kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange ||
                       pixFmt == kCVPixelFormatType_420YpCbCr10BiPlanarFullRange);
        BOOL isNv12 = (pixFmt == kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange ||
                       pixFmt == kCVPixelFormatType_420YpCbCr8BiPlanarFullRange);
        BOOL isBgra = (pixFmt == kCVPixelFormatType_32BGRA);
        int32_t fullRange = (pixFmt == kCVPixelFormatType_420YpCbCr8BiPlanarFullRange ||
                             pixFmt == kCVPixelFormatType_420YpCbCr10BiPlanarFullRange) ? 1 : 0;

        if (!isP010 && !isNv12 && !isBgra) {
            return [self presentViaCgImageFallback:pb];
        }

        size_t bufW = CVPixelBufferGetWidth(pb);
        size_t bufH = CVPixelBufferGetHeight(pb);
        if (bufW == 0 || bufH == 0) {
            return -1;
        }

        pthread_mutex_lock(&_renderMutex);
        uint32_t dw = _targetDrawableW > 0 ? _targetDrawableW : (w > 0 ? w : (uint32_t)bufW);
        uint32_t dh = _targetDrawableH > 0 ? _targetDrawableH : (h > 0 ? h : (uint32_t)bufH);
        if (dw != _curDrawableW || dh != _curDrawableH) {
            _metalLayer.drawableSize = CGSizeMake(dw, dh);
            _curDrawableW = dw;
            _curDrawableH = dh;
        }

        BOOL wantHdr = hdr && _localHdr && _psoNv12Hdr && _psoP010Hdr && _psoBgraHdr;
        int desiredHdrMode = 0;
        if (wantHdr && cs == 1 && _csPq) {
            desiredHdrMode = 1;
        } else if (wantHdr && cs == 2 && _csHlg) {
            desiredHdrMode = 2;
        }
        if (desiredHdrMode != _curHdrMode) {
            if (desiredHdrMode == 1 || desiredHdrMode == 2) {
                _metalLayer.pixelFormat = MTLPixelFormatRGBA16Float;
                _metalLayer.colorspace = (desiredHdrMode == 2) ? _csHlg : _csPq;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
                if ([_metalLayer respondsToSelector:@selector(setWantsExtendedDynamicRangeContent:)]) {
                    _metalLayer.wantsExtendedDynamicRangeContent = YES;
                }
#pragma clang diagnostic pop
            } else {
                _metalLayer.pixelFormat = MTLPixelFormatBGRA8Unorm;
                if (_csSrgb) {
                    _metalLayer.colorspace = _csSrgb;
                }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
                if ([_metalLayer respondsToSelector:@selector(setWantsExtendedDynamicRangeContent:)]) {
                    _metalLayer.wantsExtendedDynamicRangeContent = NO;
                }
#pragma clang diagnostic pop
            }
            _curHdrMode = desiredHdrMode;
        }

        CVMetalTextureRef tex0Ref = NULL;
        CVMetalTextureRef tex1Ref = NULL;
        CVReturn r0 = kCVReturnError;
        CVReturn r1 = kCVReturnSuccess;
        id<MTLRenderPipelineState> pso = nil;

        if (isBgra) {
            r0 = CVMetalTextureCacheCreateTextureFromImage(
                kCFAllocatorDefault, _mtlTexCache, pb, NULL,
                MTLPixelFormatBGRA8Unorm, bufW, bufH, 0, &tex0Ref);
            pso = (desiredHdrMode > 0) ? _psoBgraHdr : _psoBgraSdr;
        } else if (isP010) {
            size_t pw = CVPixelBufferGetWidthOfPlane(pb, 1);
            size_t ph = CVPixelBufferGetHeightOfPlane(pb, 1);
            r0 = CVMetalTextureCacheCreateTextureFromImage(
                kCFAllocatorDefault, _mtlTexCache, pb, NULL,
                MTLPixelFormatR16Unorm, bufW, bufH, 0, &tex0Ref);
            r1 = CVMetalTextureCacheCreateTextureFromImage(
                kCFAllocatorDefault, _mtlTexCache, pb, NULL,
                MTLPixelFormatRG16Unorm, pw, ph, 1, &tex1Ref);
            pso = (desiredHdrMode > 0) ? _psoP010Hdr : _psoP010Sdr;
        } else {
            size_t pw = CVPixelBufferGetWidthOfPlane(pb, 1);
            size_t ph = CVPixelBufferGetHeightOfPlane(pb, 1);
            r0 = CVMetalTextureCacheCreateTextureFromImage(
                kCFAllocatorDefault, _mtlTexCache, pb, NULL,
                MTLPixelFormatR8Unorm, bufW, bufH, 0, &tex0Ref);
            r1 = CVMetalTextureCacheCreateTextureFromImage(
                kCFAllocatorDefault, _mtlTexCache, pb, NULL,
                MTLPixelFormatRG8Unorm, pw, ph, 1, &tex1Ref);
            pso = (desiredHdrMode > 0) ? _psoNv12Hdr : _psoNv12Sdr;
        }

        if (r0 != kCVReturnSuccess || r1 != kCVReturnSuccess || !tex0Ref || (!isBgra && !tex1Ref) || !pso) {
            if (tex0Ref) CFRelease(tex0Ref);
            if (tex1Ref) CFRelease(tex1Ref);
            pthread_mutex_unlock(&_renderMutex);
            return [self presentViaCgImageFallback:pb];
        }

        id<MTLTexture> mtlTex0 = CVMetalTextureGetTexture(tex0Ref);
        id<MTLTexture> mtlTex1 = tex1Ref ? CVMetalTextureGetTexture(tex1Ref) : nil;
        if (!mtlTex0 || (!isBgra && !mtlTex1)) {
            CFRelease(tex0Ref);
            if (tex1Ref) CFRelease(tex1Ref);
            pthread_mutex_unlock(&_renderMutex);
            return -1;
        }

        id<CAMetalDrawable> drawable = [_metalLayer nextDrawable];
        if (!drawable) {
            CFRelease(tex0Ref);
            if (tex1Ref) CFRelease(tex1Ref);
            pthread_mutex_unlock(&_renderMutex);
            return 0;
        }

        id<MTLCommandBuffer> cmdBuf = [_mtlQueue commandBuffer];
        if (!cmdBuf) {
            CFRelease(tex0Ref);
            if (tex1Ref) CFRelease(tex1Ref);
            pthread_mutex_unlock(&_renderMutex);
            return -1;
        }

        MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
        rpd.colorAttachments[0].texture = drawable.texture;
        rpd.colorAttachments[0].loadAction = MTLLoadActionDontCare;
        rpd.colorAttachments[0].storeAction = MTLStoreActionStore;

        id<MTLRenderCommandEncoder> enc = [cmdBuf renderCommandEncoderWithDescriptor:rpd];
        if (!enc) {
            CFRelease(tex0Ref);
            if (tex1Ref) CFRelease(tex1Ref);
            pthread_mutex_unlock(&_renderMutex);
            return -1;
        }

        [enc setRenderPipelineState:pso];
        [enc setFragmentTexture:mtlTex0 atIndex:0];
        if (!isBgra) {
            [enc setFragmentTexture:mtlTex1 atIndex:1];
            MrdYuvUniforms u = { cs, fullRange };
            [enc setFragmentBytes:&u length:sizeof(u) atIndex:0];
        }
        [enc drawPrimitives:MTLPrimitiveTypeTriangleStrip vertexStart:0 vertexCount:4];
        [enc endEncoding];

        // Keep CVMetalTexture wrappers alive until GPU completes if needed by driver.
        [cmdBuf addCompletedHandler:^(id<MTLCommandBuffer> _Nonnull cb) {
            (void)cb;
            CFRelease(tex0Ref);
            if (tex1Ref) CFRelease(tex1Ref);
        }];
        [cmdBuf presentDrawable:drawable];
        [cmdBuf commit];

        _mtlFrameCount++;
        if ((_mtlFrameCount & 63) == 0) {
            CVMetalTextureCacheFlush(_mtlTexCache, 0);
        }
        pthread_mutex_unlock(&_renderMutex);
        return 0;
    }
}

- (int)saveLatestScreenshotToPath:(const char *)destPath errBuf:(char *)errBuf errCap:(size_t)errCap {
    CVPixelBufferRef snap = NULL;
    pthread_mutex_lock(&_pbMutex);
    if (_latestPb) {
        snap = CVPixelBufferRetain(_latestPb);
    }
    pthread_mutex_unlock(&_pbMutex);
    if (!snap) {
        snprintf(errBuf, errCap, "no decoded frame yet");
        return -1;
    }
    int rc = mrd_vt_pixel_buffer_to_png(snap, destPath, errBuf, errCap);
    CVPixelBufferRelease(snap);
    return rc;
}

@end

// ---------------------------------------------------------------------------
// Main Viewer Controller & AppDelegate
// ---------------------------------------------------------------------------

@interface MrdViewerController : NSObject <NSWindowDelegate> {
    @public
    MrdMacCallbacks _cbs;
    NSDictionary *_state;
    int _localHudMode;
    int _localHudCorner;
    int _localHudOpacity;
    int _viewportMode;
    int _zoomPct;
    BOOL _relativeMouse;
    BOOL _remoteIme;
    BOOL _swapCmdCtrl;
    BOOL _abrEnabled;
    BOOL _audioEnabled;
    BOOL _audioMuted;
    int _audioVolume;
    BOOL _hostMuted;
    BOOL _micEnabled;
    BOOL _fullscreen;
    BOOL _fsBarVisible;
}
@property(nonatomic, strong) NSWindow *window;
@property(nonatomic, strong) NSView *toolbarView;
@property(nonatomic, strong) NSView *statusDot;
@property(nonatomic, strong) NSTextField *titleLabel;
@property(nonatomic, strong) MrdVideoView *videoView;
@property(nonatomic, strong) MrdHudView *hudView;
@property(nonatomic, strong) NSButton *fsButton;
@property(nonatomic, strong) NSButton *disconnectButton;
@property(nonatomic, strong) NSTimer *fsHideTimer;
@property(nonatomic, strong) id localMouseMonitor;
- (instancetype)initWithTitle:(NSString *)title
                        width:(uint32_t)w
                       height:(uint32_t)h
                    callbacks:(MrdMacCallbacks *)cbs;
- (void)showAndActivate;
- (void)applyStateJson:(NSString *)jsonStr;
- (void)applyHudSummary:(NSString *)summary detail:(NSString *)detail hint:(NSString *)hint;
@end

static MrdViewerController *g_controller = nil;

@implementation MrdViewerController

- (NSButton *)makeToolbarButton:(NSString *)title action:(SEL)sel tag:(NSInteger)tag {
    NSButton *btn = [[NSButton alloc] initWithFrame:NSMakeRect(0, 0, 56, 26)];
    btn.title = title;
    btn.tag = tag;
    btn.target = self;
    btn.action = sel;
    btn.bordered = NO;
    btn.wantsLayer = YES;
    btn.layer.backgroundColor = [NSColor clearColor].CGColor;
    btn.layer.cornerRadius = 6.0;
    btn.font = [NSFont systemFontOfSize:12.0 weight:NSFontWeightMedium];
    btn.contentTintColor = mrd_color_rgba(226, 232, 240, 1.0);
    return btn;
}

- (instancetype)initWithTitle:(NSString *)title
                        width:(uint32_t)w
                       height:(uint32_t)h
                    callbacks:(MrdMacCallbacks *)cbs {
    self = [super init];
    if (!self) return nil;
    _cbs = *cbs;
    _zoomPct = 100;
    _abrEnabled = YES;
    _audioEnabled = YES;
    _audioVolume = 100;
    _swapCmdCtrl = YES;
    _state = @{};

    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    id savedHudMode = [defaults objectForKey:@"mrd_hud_mode"];
    _localHudMode = savedHudMode ? (int)mrd_viewport_clamp([savedHudMode intValue], 0, 2) : 0;
    id savedHudCorner = [defaults objectForKey:@"mrd_hud_corner"];
    _localHudCorner = savedHudCorner ? (int)mrd_viewport_clamp([savedHudCorner intValue], 0, 3) : 1;
    id savedHudOpacity = [defaults objectForKey:@"mrd_hud_opacity"];
    _localHudOpacity = savedHudOpacity ? (int)mrd_viewport_clamp([savedHudOpacity intValue], 20, 100) : 85;

    NSScreen *screen = [NSScreen mainScreen] ?: NSScreen.screens.firstObject;
    NSRect vis = screen ? screen.visibleFrame : NSMakeRect(0, 0, 1440, 900);
    CGFloat maxW = vis.size.width * 0.85;
    CGFloat maxH = vis.size.height * 0.85 - MRD_TOOLBAR_H;
    CGFloat aspect = (w > 0 && h > 0) ? ((CGFloat)w / (CGFloat)h) : (16.0 / 9.0);
    CGFloat winW = fmin(maxW, 1280.0);
    CGFloat winH = winW / aspect;
    if (winH > maxH) {
        winH = maxH;
        winW = winH * aspect;
    }
    winW = fmax(winW, 640.0);
    winH = fmax(winH, 400.0);
    CGFloat x = vis.origin.x + (vis.size.width - winW) * 0.5;
    CGFloat y = vis.origin.y + (vis.size.height - (winH + MRD_TOOLBAR_H)) * 0.5;

    NSWindowStyleMask style = NSWindowStyleMaskTitled |
                              NSWindowStyleMaskClosable |
                              NSWindowStyleMaskMiniaturizable |
                              NSWindowStyleMaskResizable;
    _window = [[NSWindow alloc] initWithContentRect:NSMakeRect(x, y, winW, winH + MRD_TOOLBAR_H)
                                          styleMask:style
                                            backing:NSBackingStoreBuffered
                                              defer:NO];
    _window.title = title ?: @"MobiHop 远程桌面";
    _window.appearance = [NSAppearance appearanceNamed:NSAppearanceNameDarkAqua];
    _window.backgroundColor = mrd_color_rgba(10, 16, 30, 1.0);
    _window.titlebarAppearsTransparent = YES;
    _window.minSize = NSMakeSize(640.0, 400.0);
    _window.collectionBehavior = NSWindowCollectionBehaviorFullScreenPrimary;
    _window.delegate = self;
    _window.acceptsMouseMovedEvents = YES;

    NSView *content = _window.contentView;
    content.wantsLayer = YES;
    content.layer.backgroundColor = [NSColor blackColor].CGColor;

    _videoView = [[MrdVideoView alloc] initWithFrame:NSMakeRect(0, 0, winW, winH) callbacks:&_cbs];
    _videoView->_videoW = w > 0 ? w : 1920;
    _videoView->_videoH = h > 0 ? h : 1080;
    _videoView.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    [content addSubview:_videoView];

    _hudView = [[MrdHudView alloc] initWithFrame:_videoView.frame];
    _hudView.hudMode = _localHudMode;
    _hudView.hudCorner = _localHudCorner;
    _hudView.hudOpacity = _localHudOpacity;
    _hudView.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    [content addSubview:_hudView];

    _toolbarView = [[NSView alloc] initWithFrame:NSMakeRect(0, winH, winW, MRD_TOOLBAR_H)];
    _toolbarView.wantsLayer = YES;
    _toolbarView.layer.backgroundColor = mrd_color_rgba(13, 21, 38, 0.98).CGColor;
    _toolbarView.autoresizingMask = NSViewWidthSizable | NSViewMinYMargin;
    [content addSubview:_toolbarView];

    // Status dot & title on left.
    _statusDot = [[NSView alloc] initWithFrame:NSMakeRect(14, 16, 8, 8)];
    _statusDot.wantsLayer = YES;
    _statusDot.layer.backgroundColor = mrd_color_rgba(52, 211, 153, 1.0).CGColor;
    _statusDot.layer.cornerRadius = 4.0;
    [_toolbarView addSubview:_statusDot];

    _titleLabel = [NSTextField labelWithString:(title ?: @"MobiHop 远程桌面")];
    _titleLabel.font = [NSFont systemFontOfSize:12.0 weight:NSFontWeightSemibold];
    _titleLabel.textColor = mrd_color_rgba(226, 232, 240, 1.0);
    _titleLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    [_toolbarView addSubview:_titleLabel];

    // 6 Control Center menu buttons.
    NSArray<NSString *> *labels = @[ @"显示", @"画质", @"输入", @"音频", @"工具", @"系统" ];
    NSMutableArray<NSButton *> *menuBtns = [NSMutableArray array];
    for (NSUInteger i = 0; i < labels.count; i++) {
        NSButton *b = [self makeToolbarButton:labels[i] action:@selector(onMenuButton:) tag:(NSInteger)i];
        [menuBtns addObject:b];
        [_toolbarView addSubview:b];
    }
    _fsButton = [self makeToolbarButton:@"全屏" action:@selector(onToggleFullscreen:) tag:100];
    _fsButton.layer.backgroundColor = mrd_color_rgba(56, 189, 248, 0.14).CGColor;
    [_toolbarView addSubview:_fsButton];

    _disconnectButton = [self makeToolbarButton:@"断开" action:@selector(onDisconnect:) tag:101];
    _disconnectButton.contentTintColor = mrd_color_rgba(251, 113, 133, 1.0);
    _disconnectButton.layer.backgroundColor = mrd_color_rgba(244, 63, 94, 0.14).CGColor;
    [_toolbarView addSubview:_disconnectButton];

    objc_setAssociatedObject(_toolbarView, "mrdMenuButtons", menuBtns, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    [self layoutChrome];

    // Monitor mouse near top edge in fullscreen to reveal/hide toolbar cleanly.
    __weak MrdViewerController *weakSelf = self;
    _localMouseMonitor = [NSEvent addLocalMonitorForEventsMatchingMask:NSEventMaskMouseMoved
                                                               handler:^NSEvent *(NSEvent *ev) {
        MrdViewerController *s = weakSelf;
        if (s && s->_fullscreen && ev.window == s.window) {
            CGFloat winHNow = s.window.contentView.bounds.size.height;
            CGFloat yFromTop = winHNow - ev.locationInWindow.y;
            if (yFromTop <= 6.0) {
                [s setFullscreenToolbarVisible:YES];
            } else if (yFromTop > MRD_TOOLBAR_H + 8.0 && s->_fsBarVisible) {
                [s scheduleFullscreenToolbarHide];
            }
        }
        return ev;
    }];

    return self;
}

- (void)dealloc {
    if (_localMouseMonitor) {
        [NSEvent removeMonitor:_localMouseMonitor];
        _localMouseMonitor = nil;
    }
    [_fsHideTimer invalidate];
}

- (void)layoutChrome {
    NSRect cb = self.window.contentView.bounds;
    CGFloat barH = _fullscreen ? 0.0 : MRD_TOOLBAR_H;
    CGFloat videoH = fmax(1.0, cb.size.height - barH);
    self.videoView.frame = NSMakeRect(0, 0, cb.size.width, videoH);
    self.hudView.frame = self.videoView.frame;
    if (_fullscreen) {
        self.toolbarView.frame = NSMakeRect(0, cb.size.height - MRD_TOOLBAR_H, cb.size.width, MRD_TOOLBAR_H);
        self.toolbarView.hidden = !_fsBarVisible;
    } else {
        self.toolbarView.frame = NSMakeRect(0, videoH, cb.size.width, MRD_TOOLBAR_H);
        self.toolbarView.hidden = NO;
    }

    NSArray<NSButton *> *menuBtns = objc_getAssociatedObject(self.toolbarView, "mrdMenuButtons");
    CGFloat rightX = cb.size.width - 12.0;
    self.disconnectButton.frame = NSMakeRect(rightX - 50.0, 7.0, 50.0, 26.0);
    rightX -= 58.0;
    self.fsButton.frame = NSMakeRect(rightX - 50.0, 7.0, 50.0, 26.0);
    rightX -= 60.0;
    for (NSInteger i = (NSInteger)menuBtns.count - 1; i >= 0; i--) {
        NSButton *b = menuBtns[(NSUInteger)i];
        b.frame = NSMakeRect(rightX - 48.0, 7.0, 48.0, 26.0);
        rightX -= 52.0;
    }
    CGFloat titleW = fmax(60.0, rightX - 34.0);
    self.statusDot.frame = NSMakeRect(14.0, 16.0, 8.0, 8.0);
    self.titleLabel.frame = NSMakeRect(28.0, 11.0, titleW, 18.0);
    [self.videoView updateDisplayLayerFrame];
    [self.hudView refreshLayout];
}

- (void)setFullscreenToolbarVisible:(BOOL)visible {
    _fsBarVisible = visible;
    [self.fsHideTimer invalidate];
    self.fsHideTimer = nil;
    self.toolbarView.hidden = !visible;
}

- (void)scheduleFullscreenToolbarHide {
    if (self.fsHideTimer) return;
    __weak MrdViewerController *weakSelf = self;
    self.fsHideTimer = [NSTimer scheduledTimerWithTimeInterval:0.45
                                                       repeats:NO
                                                         block:^(NSTimer *t) {
        (void)t;
        MrdViewerController *s = weakSelf;
        if (s && s->_fullscreen) {
            [s setFullscreenToolbarVisible:NO];
        }
    }];
}

- (void)showAndActivate {
    [self.window makeKeyAndOrderFront:nil];
    [self.window makeFirstResponder:self.videoView];
    [NSApp activateIgnoringOtherApps:YES];

    NSScreen *scr = self.window.screen ?: [NSScreen mainScreen];
    double maxEdr = scr ? (double)scr.maximumPotentialExtendedDynamicRangeColorComponentValue : 1.0;
    int localHdr = (maxEdr > 1.01) ? 1 : 0;
    if (self.videoView) {
        self.videoView->_localHdr = (localHdr != 0);
    }
    if (_cbs.on_ready) {
        _cbs.on_ready(_cbs.user_data, localHdr, maxEdr);
    }
}

- (void)applyStateJson:(NSString *)jsonStr {
    if (!jsonStr) return;
    NSData *data = [jsonStr dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    if (![obj isKindOfClass:[NSDictionary class]]) return;
    _state = obj;

    NSString *title = obj[@"title"];
    if ([title isKindOfClass:[NSString class]] && title.length > 0) {
        self.window.title = title;
        self.titleLabel.stringValue = title;
    }
    NSString *hint = obj[@"action_hint"];
    if ([hint isKindOfClass:[NSString class]] && hint.length > 0) {
        [self.hudView showHint:hint];
    }
    if (obj[@"audio_muted"]) _audioMuted = [obj[@"audio_muted"] boolValue];
    if (obj[@"audio_volume"]) _audioVolume = [obj[@"audio_volume"] intValue];
}

- (void)applyHudSummary:(NSString *)summary detail:(NSString *)detail hint:(NSString *)hint {
    if (summary) self.hudView.summaryText = summary;
    if (detail) self.hudView.detailText = detail;
    if (hint && hint.length > 0) [self.hudView showHint:hint];
    [self.hudView refreshLayout];
}

// Helper for menu item creation carrying JSON action dict.
- (NSMenuItem *)item:(NSString *)title
             checked:(BOOL)checked
             enabled:(BOOL)enabled
              action:(NSDictionary *)dict {
    NSMenuItem *it = [[NSMenuItem alloc] initWithTitle:title
                                                action:(enabled ? @selector(onDispatchAction:) : nil)
                                         keyEquivalent:@""];
    it.target = self;
    it.state = checked ? NSControlStateValueOn : NSControlStateValueOff;
    it.enabled = enabled;
    it.representedObject = dict;
    return it;
}

- (void)onDispatchAction:(NSMenuItem *)sender {
    NSDictionary *dict = sender.representedObject;
    if (![dict isKindOfClass:[NSDictionary class]]) return;
    NSString *t = dict[@"type"];
    if ([t isEqualToString:@"viewport_mode"]) {
        _viewportMode = [dict[@"mode"] intValue];
        _videoView->_viewportMode = _viewportMode;
        [_videoView updateDisplayLayerFrame];
        return;
    }
    if ([t isEqualToString:@"zoom_pct"]) {
        _zoomPct = [dict[@"zoom"] intValue];
        _videoView->_zoomPct = _zoomPct;
        [_videoView updateDisplayLayerFrame];
        return;
    }
    if ([t isEqualToString:@"hud_mode"]) {
        _localHudMode = (int)mrd_viewport_clamp([dict[@"mode"] intValue], 0, 2);
        self.hudView.hudMode = _localHudMode;
        [[NSUserDefaults standardUserDefaults] setInteger:_localHudMode forKey:@"mrd_hud_mode"];
        [self.hudView refreshLayout];
        return;
    }
    if ([t isEqualToString:@"hud_corner"]) {
        _localHudCorner = (int)mrd_viewport_clamp([dict[@"corner"] intValue], 0, 3);
        self.hudView.hudCorner = _localHudCorner;
        [[NSUserDefaults standardUserDefaults] setInteger:_localHudCorner forKey:@"mrd_hud_corner"];
        [self.hudView refreshLayout];
        return;
    }
    if ([t isEqualToString:@"hud_opacity"]) {
        _localHudOpacity = (int)mrd_viewport_clamp([dict[@"opacity"] intValue], 20, 100);
        self.hudView.hudOpacity = _localHudOpacity;
        [[NSUserDefaults standardUserDefaults] setInteger:_localHudOpacity forKey:@"mrd_hud_opacity"];
        [self.hudView refreshLayout];
        return;
    }
    if ([t isEqualToString:@"mouse_mode"]) {
        _relativeMouse = [dict[@"relative"] boolValue];
        [_videoView setRelativeMouse:_relativeMouse];
        [self.hudView showHint:(_relativeMouse ? @"已进入相对鼠标（Ctrl+Option 退出）" : @"已切回绝对鼠标")];
        return;
    }
    if ([t isEqualToString:@"ime_mode"]) {
        _remoteIme = [dict[@"remote"] boolValue];
        _videoView->_remoteIme = _remoteIme;
        [self.hudView showHint:(_remoteIme ? @"输入法：远端直传" : @"输入法：本地合成")];
        return;
    }
    if ([t isEqualToString:@"keymap"]) {
        _swapCmdCtrl = [dict[@"swap_cmd_ctrl"] boolValue];
    }
    if ([t isEqualToString:@"abr"]) {
        _abrEnabled = [dict[@"enabled"] boolValue];
    }
    if ([t isEqualToString:@"audio_enable"]) {
        _audioEnabled = [dict[@"enabled"] boolValue];
    }
    if ([t isEqualToString:@"audio_mute"]) {
        _audioMuted = [dict[@"muted"] boolValue];
    }
    if ([t isEqualToString:@"audio_volume"]) {
        _audioVolume = [dict[@"volume"] intValue];
    }
    if ([t isEqualToString:@"host_mute"]) {
        _hostMuted = [dict[@"muted"] boolValue];
    }
    if ([t isEqualToString:@"mic_toggle"]) {
        _micEnabled = [dict[@"enabled"] boolValue];
    }
    if ([t isEqualToString:@"upload_pick"]) {
        NSOpenPanel *panel = [NSOpenPanel openPanel];
        panel.canChooseFiles = YES;
        panel.canChooseDirectories = NO;
        panel.allowsMultipleSelection = YES;
        if ([panel runModal] == NSModalResponseOK) {
            NSMutableArray<NSString *> *paths = [NSMutableArray array];
            for (NSURL *url in panel.URLs) {
                if (url.path) [paths addObject:url.path];
            }
            if (paths.count > 0) {
                mrd_emit_action_dict(&_cbs, @{ @"type" : @"upload_files", @"paths" : paths });
            }
        }
        return;
    }
    if ([t isEqualToString:@"system_power"]) {
        NSString *act = dict[@"action"];
        NSAlert *alert = [[NSAlert alloc] init];
        alert.messageText = [act isEqualToString:@"shutdown"] ? @"确认关闭远端设备？" : @"确认重启远端设备？";
        alert.informativeText = @"该操作会立即发送至被控端执行，可能导致当前会话断开。";
        [alert addButtonWithTitle:@"确认执行"];
        [alert addButtonWithTitle:@"取消"];
        alert.alertStyle = NSAlertStyleWarning;
        if ([alert runModal] != NSAlertFirstButtonReturn) {
            return;
        }
    }
    mrd_emit_action_dict(&_cbs, dict);
}

- (void)onMenuButton:(NSButton *)sender {
    NSInteger tag = sender.tag;
    NSMenu *menu = [[NSMenu alloc] initWithTitle:@""];
    menu.autoenablesItems = NO;
    BOOL allowCtrl = [_state[@"allow_control"] boolValue];

    if (tag == 0) {
        // 显示
        NSArray *displays = _state[@"displays"];
        NSNumber *activeDisp = _state[@"active_display"];
        if ([displays isKindOfClass:[NSArray class]] && displays.count > 0) {
            for (NSDictionary *d in displays) {
                NSInteger idx = [d[@"index"] integerValue];
                NSString *lbl = [NSString stringWithFormat:@"显示器 %ld (%@×%@)",
                                 (long)(idx + 1), d[@"width"], d[@"height"]];
                BOOL cur = activeDisp && ([activeDisp integerValue] == idx);
                [menu addItem:[self item:lbl checked:cur enabled:YES
                                  action:@{ @"type" : @"switch_display", @"index" : @(idx) }]];
            }
            [menu addItem:[NSMenuItem separatorItem]];
        }
        NSString *resMode = [_state[@"resolution_mode"] isKindOfClass:[NSString class]] ? _state[@"resolution_mode"] : @"";
        [menu addItem:[self item:@"跟随本机分辨率" checked:[resMode isEqualToString:@"local"] enabled:allowCtrl
                          action:@{ @"type" : @"follow_resolution", @"mode" : @"local" }]];
        [menu addItem:[self item:@"跟随被控端分辨率" checked:[resMode isEqualToString:@"remote"] enabled:allowCtrl
                          action:@{ @"type" : @"follow_resolution", @"mode" : @"remote" }]];
        [menu addItem:[NSMenuItem separatorItem]];
        [menu addItem:[self item:@"自适应窗口 (Fit)" checked:(_viewportMode == 0) enabled:YES
                          action:@{ @"type" : @"viewport_mode", @"mode" : @0 }]];
        [menu addItem:[self item:@"铺满窗口 (Fill)" checked:(_viewportMode == 1) enabled:YES
                          action:@{ @"type" : @"viewport_mode", @"mode" : @1 }]];
        [menu addItem:[self item:@"原始像素 (1:1)" checked:(_viewportMode == 2) enabled:YES
                          action:@{ @"type" : @"viewport_mode", @"mode" : @2 }]];
        [menu addItem:[NSMenuItem separatorItem]];
        for (NSNumber *z in @[ @100, @125, @150, @175, @200 ]) {
            [menu addItem:[self item:[NSString stringWithFormat:@"缩放 %@%%", z]
                             checked:(_zoomPct == z.intValue) enabled:YES
                              action:@{ @"type" : @"zoom_pct", @"zoom" : z }]];
        }
    } else if (tag == 1) {
        // 画质
        NSString *preset = [_state[@"preset"] isKindOfClass:[NSString class]] ? _state[@"preset"] : @"";
        NSString *pfmt = [_state[@"pixel_format"] isKindOfClass:[NSString class]] ? _state[@"pixel_format"] : @"";
        BOOL hdrActive = [_state[@"stream_hdr_active"] boolValue];
        BOOL remoteHdr = [_state[@"remote_display_hdr"] boolValue];
        BOOL yuv444Ok = [_state[@"yuv444_decode_supported"] boolValue];
        BOOL p010Ok = [_state[@"p010_decode_supported"] boolValue];
        NSNumber *curFps = _state[@"target_fps"];
        NSNumber *curBr = _state[@"bitrate_bps"];

        for (NSArray *r in @[
            @[ @"720p (1280×720)", @1280, @720 ],
            @[ @"1080p (1920×1080)", @1920, @1080 ],
            @[ @"2K (2560×1440)", @2560, @1440 ],
            @[ @"4K (3840×2160)", @3840, @2160 ],
        ]) {
            NSString *key = [r[0] hasPrefix:@"2K"] ? @"2k" : ([r[0] hasPrefix:@"4K"] ? @"4k" : ([r[0] hasPrefix:@"720p"] ? @"720p" : @"1080p"));
            [menu addItem:[self item:r[0] checked:[preset hasPrefix:key] enabled:allowCtrl
                              action:@{ @"type" : @"resolution", @"max_width" : r[1], @"max_height" : r[2] }]];
        }
        [menu addItem:[NSMenuItem separatorItem]];
        for (NSNumber *fps in @[ @15, @30, @60, @90, @120, @144 ]) {
            [menu addItem:[self item:[NSString stringWithFormat:@"帧率上限 %@ fps", fps]
                             checked:(curFps && curFps.intValue == fps.intValue) enabled:allowCtrl
                              action:@{ @"type" : @"fps", @"fps" : fps }]];
        }
        [menu addItem:[NSMenuItem separatorItem]];
        for (NSNumber *kbps in @[ @6000, @15000, @30000, @50000, @80000 ]) {
            BOOL cur = curBr && abs((int)curBr.longLongValue - kbps.intValue * 1000) < 500000;
            [menu addItem:[self item:[NSString stringWithFormat:@"码率 %d Mbps", kbps.intValue / 1000]
                             checked:cur enabled:allowCtrl
                              action:@{ @"type" : @"bitrate", @"bitrate_bps" : @(kbps.intValue * 1000) }]];
        }
        [menu addItem:[NSMenuItem separatorItem]];
        [menu addItem:[self item:@"自适应码率 (ABR)" checked:_abrEnabled enabled:allowCtrl
                          action:@{ @"type" : @"abr", @"enabled" : @(!_abrEnabled) }]];
        NSString *lbl444 = yuv444Ok ? @"清晰文字 4:4:4" : @"清晰文字 4:4:4（本机暂不支持）";
        [menu addItem:[self item:lbl444 checked:[pfmt isEqualToString:@"yuv444"] enabled:(allowCtrl && yuv444Ok)
                          action:@{ @"type" : @"chroma444", @"enabled" : @(![pfmt isEqualToString:@"yuv444"]) }]];
        NSString *hdrHint = (!p010Ok) ? @"（本机不支持 10-bit）" : (!remoteHdr ? @"（远端非 HDR）" : @"");
        [menu addItem:[self item:[NSString stringWithFormat:@"HDR10 透传%@", hdrHint]
                         checked:hdrActive enabled:(allowCtrl && p010Ok && remoteHdr)
                          action:@{ @"type" : @"hdr10", @"enabled" : @(!hdrActive) }]];
        [menu addItem:[NSMenuItem separatorItem]];
        [menu addItem:[self item:@"刷新关键帧" checked:NO enabled:YES
                          action:@{ @"type" : @"keyframe" }]];
    } else if (tag == 2) {
        // 输入
        [menu addItem:[self item:@"绝对鼠标" checked:!_relativeMouse enabled:YES
                          action:@{ @"type" : @"mouse_mode", @"relative" : @NO }]];
        [menu addItem:[self item:@"相对鼠标（Ctrl+Option 退出）" checked:_relativeMouse enabled:YES
                          action:@{ @"type" : @"mouse_mode", @"relative" : @YES }]];
        [menu addItem:[NSMenuItem separatorItem]];
        [menu addItem:[self item:@"跨平台映射 (Cmd→Ctrl)" checked:_swapCmdCtrl enabled:YES
                          action:@{ @"type" : @"keymap", @"swap_cmd_ctrl" : @YES }]];
        [menu addItem:[self item:@"原始按键直通" checked:!_swapCmdCtrl enabled:YES
                          action:@{ @"type" : @"keymap", @"swap_cmd_ctrl" : @NO }]];
        [menu addItem:[NSMenuItem separatorItem]];
        [menu addItem:[self item:@"输入法：本地合成" checked:!_remoteIme enabled:YES
                          action:@{ @"type" : @"ime_mode", @"remote" : @NO }]];
        [menu addItem:[self item:@"输入法：远端直传" checked:_remoteIme enabled:YES
                          action:@{ @"type" : @"ime_mode", @"remote" : @YES }]];
        [menu addItem:[NSMenuItem separatorItem]];
        [menu addItem:[self item:@"释放所有按键" checked:NO enabled:allowCtrl
                          action:@{ @"type" : @"release_all" }]];
        [menu addItem:[NSMenuItem separatorItem]];
        NSArray *combos = @[
            @[ @"Win + D", @[ @"MetaLeft", @"KeyD" ] ],
            @[ @"Alt + Tab", @[ @"AltLeft", @"Tab" ] ],
            @[ @"任务管理器", @[ @"ControlLeft", @"ShiftLeft", @"Escape" ] ],
            @[ @"资源管理器", @[ @"MetaLeft", @"KeyE" ] ],
            @[ @"运行 Win+R", @[ @"MetaLeft", @"KeyR" ] ],
            @[ @"Alt + F4", @[ @"AltLeft", @"F4" ] ],
            @[ @"Ctrl + Alt + Del", @[ @"ControlLeft", @"AltLeft", @"Delete" ] ],
        ];
        for (NSArray *c in combos) {
            [menu addItem:[self item:c[0] checked:NO enabled:allowCtrl
                              action:@{ @"type" : @"combo", @"codes" : c[1] }]];
        }
    } else if (tag == 3) {
        // 音频
        [menu addItem:[self item:@"开启远程声音" checked:_audioEnabled enabled:YES
                          action:@{ @"type" : @"audio_enable", @"enabled" : @(!_audioEnabled) }]];
        [menu addItem:[self item:@"本机静音" checked:_audioMuted enabled:YES
                          action:@{ @"type" : @"audio_mute", @"muted" : @(!_audioMuted) }]];
        [menu addItem:[NSMenuItem separatorItem]];
        for (NSNumber *v in @[ @25, @50, @75, @100 ]) {
            [menu addItem:[self item:[NSString stringWithFormat:@"音量 %@%%", v]
                             checked:(_audioVolume == v.intValue) enabled:YES
                              action:@{ @"type" : @"audio_volume", @"volume" : v }]];
        }
        [menu addItem:[NSMenuItem separatorItem]];
        [menu addItem:[self item:@"被控端静音" checked:_hostMuted enabled:allowCtrl
                          action:@{ @"type" : @"host_mute", @"muted" : @(!_hostMuted) }]];
        [menu addItem:[self item:@"远程麦克风" checked:_micEnabled enabled:allowCtrl
                          action:@{ @"type" : @"mic_toggle", @"enabled" : @(!_micEnabled) }]];
    } else if (tag == 4) {
        // 工具
        [menu addItem:[self item:@"截取当前画面 (PNG)" checked:NO enabled:YES
                          action:@{ @"type" : @"screenshot" }]];
        [menu addItem:[NSMenuItem separatorItem]];
        [menu addItem:[self item:@"拉取远端剪贴板" checked:NO enabled:YES
                          action:@{ @"type" : @"clipboard_pull" }]];
        [menu addItem:[self item:@"推送本机剪贴板" checked:NO enabled:allowCtrl
                          action:@{ @"type" : @"clipboard_push" }]];
        [menu addItem:[NSMenuItem separatorItem]];
        [menu addItem:[self item:@"上传文件到远端…" checked:NO enabled:allowCtrl
                          action:@{ @"type" : @"upload_pick" }]];
        [menu addItem:[self item:@"刷新远端收件箱" checked:NO enabled:YES
                          action:@{ @"type" : @"file_list" }]];
        NSArray *files = _state[@"file_list"];
        if ([files isKindOfClass:[NSArray class]] && files.count > 0) {
            NSMenuItem *subItem = [[NSMenuItem alloc] initWithTitle:@"下载收件箱文件" action:nil keyEquivalent:@""];
            NSMenu *sub = [[NSMenu alloc] initWithTitle:@"下载收件箱文件"];
            for (NSDictionary *f in files) {
                NSString *name = f[@"name"];
                if (!name) continue;
                [sub addItem:[self item:name checked:NO enabled:YES
                                 action:@{ @"type" : @"file_download", @"name" : name }]];
            }
            subItem.submenu = sub;
            [menu addItem:subItem];
        }
        [menu addItem:[self item:@"刷新受控共享目录" checked:NO enabled:YES
                          action:@{ @"type" : @"shared_refresh" }]];
        NSArray *dirs = _state[@"shared_dirs"];
        if ([dirs isKindOfClass:[NSArray class]] && dirs.count > 0) {
            NSMenuItem *subItem = [[NSMenuItem alloc] initWithTitle:@"下载共享目录文件" action:nil keyEquivalent:@""];
            NSMenu *sub = [[NSMenu alloc] initWithTitle:@"下载共享目录文件"];
            int added = 0;
            for (NSDictionary *d in dirs) {
                NSArray *entries = d[@"entries"];
                if (![entries isKindOfClass:[NSArray class]]) continue;
                for (NSDictionary *e in entries) {
                    if ([e[@"is_dir"] boolValue]) continue;
                    NSString *rp = e[@"rel_path"];
                    if (!rp || added >= 16) continue;
                    [sub addItem:[self item:rp checked:NO enabled:YES
                                     action:@{ @"type" : @"shared_download", @"rel_path" : rp }]];
                    added++;
                }
            }
            if (added > 0) {
                subItem.submenu = sub;
                [menu addItem:subItem];
            }
        }
        [menu addItem:[NSMenuItem separatorItem]];
        [menu addItem:[self item:@"HUD：紧凑" checked:(_localHudMode == 0) enabled:YES
                          action:@{ @"type" : @"hud_mode", @"mode" : @0 }]];
        [menu addItem:[self item:@"HUD：详细" checked:(_localHudMode == 1) enabled:YES
                          action:@{ @"type" : @"hud_mode", @"mode" : @1 }]];
        [menu addItem:[self item:@"HUD：隐藏" checked:(_localHudMode == 2) enabled:YES
                          action:@{ @"type" : @"hud_mode", @"mode" : @2 }]];
        {
            NSMenuItem *posItem = [[NSMenuItem alloc] initWithTitle:@"HUD 位置" action:nil keyEquivalent:@""];
            NSMenu *posMenu = [[NSMenu alloc] initWithTitle:@"HUD 位置"];
            NSArray<NSString *> *cornerNames = @[ @"左上角", @"右上角", @"左下角", @"右下角" ];
            for (NSInteger ci = 0; ci < (NSInteger)cornerNames.count; ci++) {
                [posMenu addItem:[self item:cornerNames[(NSUInteger)ci]
                                    checked:(_localHudCorner == (int)ci)
                                    enabled:YES
                                     action:@{ @"type" : @"hud_corner", @"corner" : @(ci) }]];
            }
            posItem.submenu = posMenu;
            [menu addItem:posItem];
        }
        {
            NSMenuItem *opItem = [[NSMenuItem alloc] initWithTitle:@"HUD 透明度" action:nil keyEquivalent:@""];
            NSMenu *opMenu = [[NSMenu alloc] initWithTitle:@"HUD 透明度"];
            for (NSNumber *opVal in @[ @30, @50, @70, @85, @100 ]) {
                [opMenu addItem:[self item:[NSString stringWithFormat:@"%@%%", opVal]
                                   checked:(_localHudOpacity == opVal.intValue)
                                   enabled:YES
                                    action:@{ @"type" : @"hud_opacity", @"opacity" : opVal }]];
            }
            opItem.submenu = opMenu;
            [menu addItem:opItem];
        }
    } else if (tag == 5) {
        // 系统
        [menu addItem:[self item:@"防窥：关闭显示" checked:NO enabled:allowCtrl
                          action:@{ @"type" : @"privacy", @"mode" : @"blank" }]];
        [menu addItem:[self item:@"防窥：隐私屏保" checked:NO enabled:allowCtrl
                          action:@{ @"type" : @"privacy", @"mode" : @"cover" }]];
        [menu addItem:[self item:@"关闭防窥隐私屏" checked:NO enabled:allowCtrl
                          action:@{ @"type" : @"privacy", @"mode" : @"off" }]];
        [menu addItem:[NSMenuItem separatorItem]];
        [menu addItem:[self item:@"锁定远端屏幕" checked:NO enabled:allowCtrl
                          action:@{ @"type" : @"system_lock" }]];
        [menu addItem:[self item:@"重启远端设备…" checked:NO enabled:allowCtrl
                          action:@{ @"type" : @"system_power", @"action" : @"restart" }]];
        [menu addItem:[self item:@"关闭远端设备…" checked:NO enabled:allowCtrl
                          action:@{ @"type" : @"system_power", @"action" : @"shutdown" }]];
    }

    NSPoint pt = NSMakePoint(0, sender.bounds.size.height + 4.0);
    [menu popUpMenuPositioningItem:nil atLocation:pt inView:sender];
}

- (void)onToggleFullscreen:(id)sender {
    (void)sender;
    [self.window toggleFullScreen:nil];
}

- (void)onDisconnect:(id)sender {
    (void)sender;
    [self.window close];
}

// NSWindowDelegate
- (void)windowDidResize:(NSNotification *)notification {
    (void)notification;
    [self layoutChrome];
}

- (void)windowDidEnterFullScreen:(NSNotification *)notification {
    (void)notification;
    _fullscreen = YES;
    _fsBarVisible = NO;
    self.fsButton.title = @"退出";
    [self layoutChrome];
}

- (void)windowDidExitFullScreen:(NSNotification *)notification {
    (void)notification;
    _fullscreen = NO;
    _fsBarVisible = YES;
    self.fsButton.title = @"全屏";
    [self layoutChrome];
}

- (void)windowDidBecomeKey:(NSNotification *)notification {
    (void)notification;
    mrd_emit_action_dict(&_cbs, @{ @"type" : @"clipboard_rescan" });
}

- (void)windowDidResignKey:(NSNotification *)notification {
    (void)notification;
    [_videoView setRelativeMouse:NO];
    [_videoView releaseAllModifiers];
    mrd_emit_action_dict(&_cbs, @{ @"type" : @"release_all" });
}

- (void)windowWillClose:(NSNotification *)notification {
    (void)notification;
    [_videoView setRelativeMouse:NO];
    if (_cbs.on_window_closed) {
        _cbs.on_window_closed(_cbs.user_data);
    }
    [NSApp stop:nil];
    // Post a dummy event so [NSApp run] wakes up immediately.
    NSEvent *ev = [NSEvent otherEventWithType:NSEventTypeApplicationDefined
                                     location:NSZeroPoint
                                modifierFlags:0
                                    timestamp:0
                                 windowNumber:0
                                      context:nil
                                      subtype:0
                                        data1:0
                                        data2:0];
    [NSApp postEvent:ev atStart:YES];
}

@end

// ---------------------------------------------------------------------------
// Exported C-ABI for Rust (`macos/viewer.rs`)
// ---------------------------------------------------------------------------

int mrd_macos_viewer_run(const char *initial_title,
                         uint32_t init_w,
                         uint32_t init_h,
                         const MrdMacCallbacks *cbs) {
    @autoreleasepool {
        if (!cbs) {
            return -1;
        }
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyRegular];

        // Minimal macOS menu bar so Cmd+H / Cmd+M / Cmd+Ctrl+F work natively.
        NSMenu *menubar = [[NSMenu alloc] init];
        NSMenuItem *appMenuItem = [[NSMenuItem alloc] init];
        [menubar addItem:appMenuItem];
        NSMenu *appMenu = [[NSMenu alloc] init];
        [appMenu addItemWithTitle:@"隐藏 MobiHop 查看器" action:@selector(hide:) keyEquivalent:@"h"];
        [appMenu addItem:[NSMenuItem separatorItem]];
        [appMenu addItemWithTitle:@"退出查看器" action:@selector(terminate:) keyEquivalent:@"q"];
        appMenuItem.submenu = appMenu;

        NSMenuItem *winMenuItem = [[NSMenuItem alloc] init];
        [menubar addItem:winMenuItem];
        NSMenu *winMenu = [[NSMenu alloc] initWithTitle:@"窗口"];
        [winMenu addItemWithTitle:@"最小化" action:@selector(performMiniaturize:) keyEquivalent:@"m"];
        [winMenu addItemWithTitle:@"进入/退出全屏" action:@selector(toggleFullScreen:) keyEquivalent:@"f"];
        winMenuItem.submenu = winMenu;
        app.mainMenu = menubar;

        NSString *title = initial_title ? [NSString stringWithUTF8String:initial_title] : @"MobiHop 远程桌面";
        g_controller = [[MrdViewerController alloc] initWithTitle:title
                                                            width:init_w
                                                           height:init_h
                                                        callbacks:(MrdMacCallbacks *)cbs];
        [g_controller showAndActivate];
        [app run];
        g_controller = nil;
        return 0;
    }
}

void mrd_macos_viewer_stop(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (g_controller && g_controller.window) {
            [g_controller.window close];
        } else if (NSApp) {
            [NSApp stop:nil];
        }
    });
}

const char *mrd_macos_viewer_presenter_backend(void) {
    MrdViewerController *ctrl = g_controller;
    if (!ctrl || !ctrl.videoView) {
        return "unknown";
    }
    return [ctrl.videoView presenterBackend];
}

int mrd_macos_viewer_present_pb(void *cv_pixel_buffer,
                                uint32_t width,
                                uint32_t height,
                                int color_space,
                                int hdr_active) {
    MrdViewerController *ctrl = g_controller;
    if (!ctrl || !ctrl.videoView || !cv_pixel_buffer) {
        return -1;
    }
    return [ctrl.videoView presentPixelBuffer:(CVPixelBufferRef)cv_pixel_buffer
                                        width:width
                                       height:height
                                   colorSpace:color_space
                                    hdrActive:(hdr_active != 0)];
}

void mrd_macos_viewer_update_cursor(int visible,
                                    uint64_t hash,
                                    uint32_t w,
                                    uint32_t h,
                                    int32_t hot_x,
                                    int32_t hot_y,
                                    const uint8_t *rgba,
                                    size_t rgba_len) {
    NSData *rgbaCopy = (rgba && rgba_len > 0) ? [NSData dataWithBytes:rgba length:rgba_len] : nil;
    dispatch_async(dispatch_get_main_queue(), ^{
        MrdViewerController *ctrl = g_controller;
        if (!ctrl || !ctrl.videoView) return;
        [ctrl.videoView.cursorCache applyVisible:(visible != 0)
                                            hash:hash
                                           width:w
                                          height:h
                                            hotX:hot_x
                                            hotY:hot_y
                                            rgba:(const uint8_t *)rgbaCopy.bytes
                                         rgbaLen:rgbaCopy.length];
        [ctrl.window invalidateCursorRectsForView:ctrl.videoView];
    });
}

void mrd_macos_viewer_update_state(const char *state_json) {
    if (!state_json) return;
    NSString *copy = [NSString stringWithUTF8String:state_json];
    if (!copy) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        if (g_controller) {
            [g_controller applyStateJson:copy];
        }
    });
}

void mrd_macos_viewer_update_hud(const char *summary_utf8,
                                 const char *detail_utf8,
                                 const char *hint_utf8) {
    NSString *s = summary_utf8 ? [NSString stringWithUTF8String:summary_utf8] : nil;
    NSString *d = detail_utf8 ? [NSString stringWithUTF8String:detail_utf8] : nil;
    NSString *h = hint_utf8 ? [NSString stringWithUTF8String:hint_utf8] : nil;
    dispatch_async(dispatch_get_main_queue(), ^{
        if (g_controller) {
            [g_controller applyHudSummary:s detail:d hint:h];
        }
    });
}

int mrd_macos_viewer_save_screenshot(const char *dest_path, char *err_buf, size_t err_cap) {
    MrdViewerController *ctrl = g_controller;
    if (!ctrl || !ctrl.videoView) {
        snprintf(err_buf, err_cap, "viewer not ready");
        return -1;
    }
    return [ctrl.videoView saveLatestScreenshotToPath:dest_path errBuf:err_buf errCap:err_cap];
}
