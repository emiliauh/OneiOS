// SPDX-License-Identifier: MIT
// Host test of the capture plug-in's device on the Mac, against macOS 27's own CoreMedia and CMCapture (the same
// derived-object machinery and capture classes as iOS 27's; nothing of Apple's is in the repository). It checks:
//   - H9ISPCaptureDeviceCreate makes a FigCaptureDevice of CMCaptureDevice's class with one stream (the back camera),
//     whose formats come from an AVCaptureSession.plist (a stand-in written here) and whose properties answer;
//   - CMCapture's own BWFigCaptureDeviceVendor (macOS's), given our create function, makes the device (Apple's code calls ours);
//   - a frame from the stand-in node reaches the PixelBufferHandler of the PrimaryScaler output, scaled into a buffer
//     of the pool the "graph" (this test) gave, with the right levels.
// The node: a file with 48 bytes of room for the reader's two commands (its write()s move the offset), then one frame.
#import <Foundation/Foundation.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#include <dlfcn.h>
#include <mach/mach_time.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include "OneiOSCamera.h"
#include "oneios_camera.h"

typedef struct OpaqueCMBaseObject *Obj;
struct base_class { uint64_t version, size; void *equal, *invalidate, *finalize, *desc;
  OSStatus (*copy)(Obj, CFStringRef, CFAllocatorRef, void *); OSStatus (*set)(Obj, CFStringRef, CFTypeRef); };
struct device_class { uint64_t version; void *pses; OSStatus (*request)(Obj, CFArrayRef, CFDictionaryRef); OSStatus (*relinquish)(Obj, CFArrayRef, CFDictionaryRef); };
struct stream_class { uint64_t version; OSStatus (*start)(Obj); OSStatus (*stop)(Obj); };
struct vtable { const void *reserved; const struct base_class *base; const void *derived; };
extern OSStatus H9ISPCaptureDeviceCreate(CFAllocatorRef, CFDictionaryRef, Obj *);

static int checks, failures;
#define CHECK(c) do { checks++; if (!(c)) { failures++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static const struct vtable *vt(Obj o) { return ((const struct vtable *(*)(Obj))dlsym(RTLD_DEFAULT, "CMBaseObjectGetVTable"))(o); }
static CFTypeRef prop(Obj o, const char *name)
{
  CFTypeRef v = NULL;
  CFStringRef k = CFStringCreateWithCString(NULL, name, kCFStringEncodingUTF8);
  OSStatus e = vt(o)->base->copy(o, k, NULL, &v);
  CFRelease(k);
  return e ? NULL : v;
}

@interface TestZeroColorNode : NSObject
- (int)colorSpaceProperties;
- (id)configuration;
@end

@implementation TestZeroColorNode
- (int)colorSpaceProperties { return 0; }
- (id)configuration { return nil; }
@end

int main(void)
{
  @autoreleasepool {
    CHECK(dlopen("/System/Library/PrivateFrameworks/CMCaptureDevice.framework/CMCaptureDevice", RTLD_NOW) != NULL);
    CHECK(dlopen("/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture", RTLD_NOW) != NULL);
    const char *node = getenv("ONEIOS_TEST_NODE"), *plist = getenv("ONEIOS_TEST_PLIST");
    // The stand-in plist: one back camera with two stream formats, as the device's own file names them, one an FES companion
    // (CMCapture's "Photo[FESCompanionFormat]"), and a third in the device's deviceInfoBase file beside it.
    NSDictionary *fmts = @{ @"Photo": @{ @"SensorWidth": @4224, @"SensorHeight": @3024, @"MaxFrameRate": @60,
                                         @"FESCompanionFormats": @[ @{ @"MaxFrameRate": @30, @"FESWidth": @2464, @"FESHeight": @1764 } ] },
                            @"Video-Binned-60": @{ @"Binned": @YES, @"SensorWidth": @2112, @"SensorHeight": @1512 } };
    NSDictionary *root = @{ @"AVCaptureDevices": @[ @{ @"uniqueName": @"Back Camera", @"deviceInfoBase": @"BackCamera-DeviceInfoBase.plist",
                                                       @"MultiStream": @{ @"FigCaptureStreamFormats": fmts } } ] };
    CHECK([root writeToURL:[NSURL fileURLWithPath:@(plist)] error:nil]);
    NSDictionary *base = @{ @"MultiStream": @{ @"FigCaptureStreamFormats": @{ @"Video-30": @{ @"SensorWidth": @4224, @"SensorHeight": @2376, @"MaxFrameRate": @30 } } } };
    NSString *base_path = [[@(plist) stringByDeletingLastPathComponent] stringByAppendingPathComponent:@"BackCamera-DeviceInfoBase.plist"];
    CHECK([base writeToURL:[NSURL fileURLWithPath:base_path] error:nil]);
    // One frame, 64x48, rows 80 bytes apart: luma = column * 4, chroma 128 (grey).
    enum { W = 64, H = 48, STRIDE = 80 };
    static uint8_t picture[STRIDE * H * 3 / 2];
    for (int r = 0; r < H; r++) for (int x = 0; x < STRIDE; x++) picture[r * STRIDE + x] = (uint8_t)(x * 4);
    memset(picture + STRIDE * H, 128, STRIDE * H / 2);
    struct oc_frame wire = { .magic = OC_FRAME_MAGIC, .sequence = 7, .timestamp_ns = 1, .width = W, .height = H, .stride = STRIDE,
                             .format = OC_FMT_NV12, .bytes = sizeof picture, .role = OC_ROLE_WIDE, .orientation = 90, .fps = 30 };
    struct oneios_camera_frame header;
    oca_header(&header, &wire, OC_FACING_BACK, mach_absolute_time());
    NSMutableData *file = [NSMutableData dataWithLength:2 * sizeof(struct oneios_camera_command)];
    [file appendBytes:&header length:sizeof header];
    [file appendBytes:picture length:sizeof picture];
    CHECK([file writeToFile:@(node) atomically:NO]);

    Obj device = NULL;
    CHECK(H9ISPCaptureDeviceCreate(kCFAllocatorDefault, NULL, &device) == 0 && device != NULL);
    if (!device) { printf("camera device (Mac): %d checks, %d failed\n", checks, failures); return 1; }
    const void *(*device_class)(void) = dlsym(RTLD_DEFAULT, "FigCaptureDeviceGetClassID");
    const void *(*base_class_of)(Obj) = dlsym(RTLD_DEFAULT, "CMBaseObjectGetClassID");
    CHECK(base_class_of(device) == device_class());
    CFArrayRef streams = prop(device, "StreamArray");
    CHECK(streams && CFArrayGetCount(streams) == 1);
    Obj stream = (Obj)CFArrayGetValueAtIndex(streams, 0);
    CFStringRef port = prop(stream, "PortType");
    CFStringRef *back = dlsym(RTLD_DEFAULT, "kFigCapturePortType_BackFacingCamera");
    CHECK(port && back && CFEqual(port, *back));
    CFArrayRef formats = prop(stream, "SupportedFormatsArray");
    // the named ones in name order (the base's Video-30 among them), then the companion
    CHECK(formats && CFArrayGetCount(formats) == 4);
    if (formats && CFArrayGetCount(formats) == 4) {
      NSDictionary *f0 = (__bridge NSDictionary *)CFArrayGetValueAtIndex(formats, 0), *f1 = (__bridge NSDictionary *)CFArrayGetValueAtIndex(formats, 1);
      NSDictionary *f2 = (__bridge NSDictionary *)CFArrayGetValueAtIndex(formats, 2), *f3 = (__bridge NSDictionary *)CFArrayGetValueAtIndex(formats, 3);
      CHECK([f0[@"FormatName"] isEqual:@"Photo"] && [f0[@"SensorWidth"] intValue] == 4224 && [f0[@"VideoMaxFrameRate"] intValue] == 60);
      CHECK([f1[@"FormatName"] isEqual:@"Video-30"] && [f1[@"SensorHeight"] intValue] == 2376);
      CHECK([f2[@"FormatName"] isEqual:@"Video-Binned-60"] && [f2[@"VideoIsBinned"] boolValue] && [f2[@"VideoMaxFrameRate"] intValue] == 30);
      CHECK([f3[@"FormatName"] isEqual:@"Photo[FESCompanionFormat]"] && [f3[@"FrontEndScalerOutputWidth"] intValue] == 2464 &&
            [f3[@"VideoMaxFrameRate"] intValue] == 30 && [f3[@"FES"] boolValue]);
      CMFormatDescriptionRef fd = (__bridge CMFormatDescriptionRef)f0[@"FormatDescription"];
      CHECK(fd && CMVideoFormatDescriptionGetDimensions(fd).height == 3024);
      NSDictionary *so = f0[@"SupportedOutputs"];
      CHECK(so[@"PrimaryScaler"] != nil && so[@"StillImage"] != nil && so[@"StillImageRaw"] != nil &&
            so[@"Raw"] != nil && so[@"HueMap"] != nil && so[@"Depth"] != nil && so[@"Metadata"] != nil);
      NSArray *rawPfs = so[@"StillImageRaw"][@"SupportedPixelFormats"];
      CHECK(rawPfs != nil && [rawPfs containsObject:@(kCVPixelFormatType_14Bayer_BGGR)]);
    }
    CHECK(prop(stream, "PixelSize") != NULL && prop(stream, "Clock") != NULL && prop(stream, "SupportedPropertiesDictionary") != NULL);
    // ModuleInfo: sensorID plus module IDs required by FigMotionGetGravityFactor / FigMotionGetCameraCharacterizationData
    NSDictionary *mi = (__bridge_transfer NSDictionary *)prop(stream, "ModuleInfo");
    CHECK(mi && mi[@"sensorID"] != nil && mi[@"ModuleLensID"] != nil && mi[@"ModuleActuatorID"] != nil &&
          mi[@"ModuleIntegratorID"] != nil && mi[@"ModuleFocusID"] != nil && [mi[@"ModuleFocusID"] intValue] != 0 &&
          mi[@"ModuleIRFilterID"] != nil);
    // SensorRawOutputBufferPoolRequirements (NSDictionary) &
    // ActiveNondisruptiveSwitchingFormatsSensorRawOutputBufferPoolRequirements (NSArray<NSDictionary *>):
    // all 6 CoreVideo keys checked by BWFigVideoCaptureDevice sensorRawPixelFormat
    NSDictionary *rawReqs = (__bridge_transfer NSDictionary *)prop(stream, "SensorRawOutputBufferPoolRequirements");
    NSArray *rawReqsArr = (__bridge_transfer NSArray *)prop(stream, "ActiveNondisruptiveSwitchingFormatsSensorRawOutputBufferPoolRequirements");
    CHECK([rawReqs isKindOfClass:[NSDictionary class]]);
    CHECK([rawReqsArr isKindOfClass:[NSArray class]] && rawReqsArr.count == 1 && [rawReqsArr[0] isKindOfClass:[NSDictionary class]]);
    for (NSDictionary *d in @[ rawReqs ?: @{}, (rawReqsArr.count ? rawReqsArr[0] : @{}) ]) {
      CHECK(d[(id)kCVPixelBufferPoolMinimumBufferCountKey] != nil &&
            d[(id)kCVPixelBufferWidthKey] != nil && d[(id)kCVPixelBufferHeightKey] != nil &&
            d[(id)kCVPixelBufferBytesPerRowAlignmentKey] != nil &&
            d[(id)kCVPixelBufferPlaneAlignmentKey] != nil &&
            [d[(id)kCVPixelBufferPixelFormatTypeKey] unsignedIntValue] == 0x62766338u); // PF_BVC8 ('bvc8')
    }
    // WhiteBalanceGain: listed (CMCapture asks it with requireSupported) and 1.0 each in 4.12 fixed point
    NSDictionary *wb = (__bridge_transfer NSDictionary *)prop(stream, "WhiteBalanceGain");
    CHECK(wb && [wb[@"RedGain"] intValue] == 4096 && [wb[@"GreenGain"] intValue] == 4096 && [wb[@"BlueGain"] intValue] == 4096);
    NSDictionary *supported = (__bridge NSDictionary *)prop(stream, "SupportedPropertiesDictionary");
    CHECK(supported[@"WhiteBalanceGain"] != nil && supported[@"ModuleInfo"] != nil && supported[@"Manufacturer"] != nil);
    CHECK([supported[@"TorchLevel"][@"ReadWriteStatus"] isEqual:@"ReadWrite"] &&
          [supported[@"TorchActive"][@"ReadWriteStatus"] isEqual:@"ReadOnly"] &&
          [supported[@"TorchOverheated"][@"ReadWriteStatus"] isEqual:@"ReadOnly"] &&
          [supported[@"ImagerUnlockAWBNow"][@"ReadWriteStatus"] isEqual:@"WriteOnly"] &&
          [supported[@"AEEnabled"][@"ReadWriteStatus"] isEqual:@"ReadWrite"] &&
          [supported[@"AWBEnabled"][@"ReadWriteStatus"] isEqual:@"ReadWrite"] &&
          [supported[@"MinIntegrationTime"][@"ReadWriteStatus"] isEqual:@"ReadWrite"]);
    // SceneClassifierVersion: listed read-write (the still-image graph sets it with requireSupported; unlisted, Boot 15's
    // graph failed -16401) and read back as set
    CHECK([supported[@"SceneClassifierVersion"][@"ReadWriteStatus"] isEqual:@"ReadWrite"]);
    CHECK(vt(stream)->base->set(stream, CFSTR("SceneClassifierVersion"), (__bridge CFTypeRef)@1282) == 0);
    NSNumber *scene = (__bridge_transfer NSNumber *)prop(stream, "SceneClassifierVersion");
    CHECK(scene != nil && scene.intValue == 1282);
    // Exposure / 3A / focus / zoom / color state readback, Lock/Unlock transitions, and TorchOverheated read-only check.
    CHECK(vt(stream)->base->set(stream, CFSTR("ZoomFactor"), (__bridge CFTypeRef)@0.5) == 0 &&
          [((__bridge_transfer NSNumber *)prop(stream, "ZoomFactor")) doubleValue] == 1.0);
    CHECK(vt(stream)->base->set(stream, CFSTR("ZoomFactor"), (__bridge CFTypeRef)@12.0) == 0 &&
          [((__bridge_transfer NSNumber *)prop(stream, "ZoomFactor")) doubleValue] == 8.0);
    CHECK(vt(stream)->base->set(stream, CFSTR("ZoomFactor"), (__bridge CFTypeRef)@2.5) == 0 &&
          [((__bridge_transfer NSNumber *)prop(stream, "ZoomFactor")) doubleValue] == 2.5);
    CHECK(vt(stream)->base->set(stream, CFSTR("ExposureBias"), (__bridge CFTypeRef)@-1.5) == 0 &&
          [((__bridge_transfer NSNumber *)prop(stream, "ExposureBias")) doubleValue] == -1.5);
    CHECK(vt(stream)->base->set(stream, CFSTR("ExposureMode"), (__bridge CFTypeRef)@2) == 0 &&
          [((__bridge_transfer NSNumber *)prop(stream, "ExposureMode")) intValue] == 2);
    CHECK(vt(stream)->base->set(stream, CFSTR("MinIntegrationTime"), (__bridge CFTypeRef)@0.001) == 0 &&
          [((__bridge_transfer NSNumber *)prop(stream, "MinIntegrationTime")) doubleValue] == 0.001);
    CHECK(vt(stream)->base->set(stream, CFSTR("MaxIntegrationTime"), (__bridge CFTypeRef)@0.05) == 0 &&
          [((__bridge_transfer NSNumber *)prop(stream, "MaxIntegrationTime")) doubleValue] == 0.05);
    CHECK(vt(stream)->base->set(stream, CFSTR("AEMinGain"), (__bridge CFTypeRef)@1.5) == 0 &&
          [((__bridge_transfer NSNumber *)prop(stream, "AEMinGain")) doubleValue] == 1.5);
    CHECK(vt(stream)->base->set(stream, CFSTR("AEMaxGain"), (__bridge CFTypeRef)@8.0) == 0 &&
          [((__bridge_transfer NSNumber *)prop(stream, "AEMaxGain")) doubleValue] == 8.0);
    CHECK(vt(stream)->base->set(stream, CFSTR("AutoFocusMode"), (__bridge CFTypeRef)@2) == 0 &&
          [((__bridge_transfer NSNumber *)prop(stream, "AutoFocusMode")) intValue] == 2);
    CHECK(vt(stream)->base->set(stream, CFSTR("ColorSpace"), (__bridge CFTypeRef)@1) == 0 &&
          [((__bridge_transfer NSNumber *)prop(stream, "ColorSpace")) intValue] == 1);
    CHECK(vt(stream)->base->set(stream, CFSTR("DeviceOrientation"), (__bridge CFTypeRef)@90) == 0 &&
          [((__bridge_transfer NSNumber *)prop(stream, "DeviceOrientation")) intValue] == 90);
    CHECK([((__bridge_transfer NSNumber *)prop(stream, "AEEnabled")) boolValue] == YES &&
          vt(stream)->base->set(stream, CFSTR("LockAENow"), (__bridge CFTypeRef)@YES) == 0 &&
          [((__bridge_transfer NSNumber *)prop(stream, "AEEnabled")) boolValue] == NO &&
          vt(stream)->base->set(stream, CFSTR("UnlockAENow"), (__bridge CFTypeRef)@YES) == 0 &&
          [((__bridge_transfer NSNumber *)prop(stream, "AEEnabled")) boolValue] == YES);
    CHECK([((__bridge_transfer NSNumber *)prop(stream, "AWBEnabled")) boolValue] == YES &&
          vt(stream)->base->set(stream, CFSTR("LockAWBNow"), (__bridge CFTypeRef)@YES) == 0 &&
          [((__bridge_transfer NSNumber *)prop(stream, "AWBEnabled")) boolValue] == NO &&
          vt(stream)->base->set(stream, CFSTR("ImagerUnlockAWBNow"), (__bridge CFTypeRef)@YES) == 0 &&
          [((__bridge_transfer NSNumber *)prop(stream, "AWBEnabled")) boolValue] == YES);
    CHECK([supported[@"TorchOverheated"][@"ReadWriteStatus"] isEqual:@"ReadOnly"]);
    NSNumber *overheated = (__bridge_transfer NSNumber *)prop(stream, "TorchOverheated");
    CHECK(overheated != nil && !overheated.boolValue);
    CHECK(vt(device)->base->set(device, CFSTR("ClientIsActive"), (__bridge CFTypeRef)@NO) == 0 &&
          [((__bridge_transfer NSNumber *)prop(device, "ClientIsActive")) boolValue] == NO &&
          vt(device)->base->set(device, CFSTR("ClientIsActive"), (__bridge CFTypeRef)@YES) == 0 &&
          vt(device)->base->set(device, CFSTR("MemoryPoolID"), (__bridge CFTypeRef)@42) == 0 &&
          [((__bridge_transfer NSNumber *)prop(device, "MemoryPoolID")) longLongValue] == 42);
    CHECK(prop(stream, "NoSuchProperty") == NULL);
    CHECK(prop(device, "SupportedPropertiesDictionary") != NULL);

    // Apple's vendor with our function: it calls H9ISPCaptureDeviceCreate and keeps the device.
    Class vendor_class = objc_getClass("BWFigCaptureDeviceVendor");
    CHECK(vendor_class != Nil);
    if (vendor_class) {
      id v = ((id (*)(id, SEL))objc_msgSend)(vendor_class, sel_registerName("alloc"));
      v = ((id (*)(id, SEL, void *))objc_msgSend)(v, sel_registerName("initWithDefaultDeviceCreateFunction:"), (void *)H9ISPCaptureDeviceCreate);
      CHECK(v != nil);
      int err = 0;
      id d = v ? ((id (*)(id, SEL, id, int *))objc_msgSend)(v, sel_registerName("copyDeviceForPublishingWithID:error:"), @"Default", &err) : nil;
      printf("vendor: device %s, error %d\n", d ? [[d description] UTF8String] : "(nil)", err);
      CHECK(d != nil && err == 0);
    }

    // The graph's side: a pool for PrimaryScaler, the handler, then reserve and start.
    CVPixelBufferPoolRef pool = NULL;
    NSDictionary *attrs = @{ (id)kCVPixelBufferPixelFormatTypeKey: @(kCVPixelFormatType_420YpCbCr8BiPlanarFullRange),
                             (id)kCVPixelBufferWidthKey: @32, (id)kCVPixelBufferHeightKey: @24, (id)kCVPixelBufferIOSurfacePropertiesKey: @{} };
    CHECK(CVPixelBufferPoolCreate(NULL, NULL, (__bridge CFDictionaryRef)attrs, &pool) == 0);
    __block int given = 0; __block int y_left = -1, y_right = -1, c = -1;
    void (^handler)(CVPixelBufferRef, CMTime) = ^(CVPixelBufferRef pb, CMTime t) {
      (void)t;
      CVPixelBufferLockBaseAddress(pb, kCVPixelBufferLock_ReadOnly);
      const uint8_t *yp = CVPixelBufferGetBaseAddressOfPlane(pb, 0), *cp = CVPixelBufferGetBaseAddressOfPlane(pb, 1);
      y_left = yp[0]; y_right = yp[31]; c = cp[0];
      CVPixelBufferUnlockBaseAddress(pb, kCVPixelBufferLock_ReadOnly);
      given++;
    };
    const struct vtable *sv = vt(stream);
    CHECK(sv->base->set(stream, CFSTR("VideoOutputConfigurations"), (__bridge CFTypeRef)@{ @"PrimaryScaler": @{ @"BufferPool": (__bridge id)pool } }) == 0);
    CHECK(sv->base->set(stream, CFSTR("VideoOutputHandlers"), (__bridge CFTypeRef)@{ @"PrimaryScaler": @{ @"PixelBufferHandler": handler } }) == 0);
    CHECK(sv->base->set(stream, CFSTR("VideoOutputsEnabled"), (__bridge CFTypeRef)@{ @"PrimaryScaler": @YES }) == 0);
    CHECK(sv->base->set(stream, CFSTR("FormatIndex"), (__bridge CFTypeRef)@1) == 0);
    CHECK(sv->base->set(stream, CFSTR("FormatIndex"), (__bridge CFTypeRef)@9) != 0);
    // Color info outside source-node hooks returns 709/709/601 defaults; a node reporting colorSpaceProperties == 0
    // resolves to BWVideoFormat's non-color-managed props (1) instead of returning NULL (-12780 on FrontVirtualWide).
    Class bw_fmt = objc_getClass("BWVideoFormat");
    CHECK(bw_fmt != Nil);
    NSDictionary *expected_props1 = ((id (*)(Class, SEL, int))objc_msgSend)(
        bw_fmt, sel_registerName("pixelBufferAttachmentsForColorSpaceProperties:"), 1);
    int resolved_props = ((int (*)(Class, SEL, int, uint32_t, CMVideoDimensions, uint32_t))objc_msgSend)(
        bw_fmt,
        sel_registerName("colorSpacePropertiesWithSourceColorSpace:sourcePixelFormat:sourceDimensions:requestedPixelFormat:"),
        0, '420f', (CMVideoDimensions){0, 0}, '420f');
    CHECK(resolved_props == 1 && expected_props1 != nil);
    NSDictionary *unhooked_colors = (__bridge_transfer NSDictionary *)prop(stream, "VideoOutputsColorInfo");
    CHECK(unhooked_colors != nil && [unhooked_colors[@"PrimaryScaler"] isEqualToDictionary:expected_props1]);
    const char *cnames[] = { "PrimaryScaler", "StillImage" };
    CHECK(oneios_camera_node_colour_info(cnames, 2) == NULL);
    TestZeroColorNode *zero_node = [TestZeroColorNode new];
    NSDictionary *zero_colors = (__bridge_transfer NSDictionary *)oneios_camera_node_colour_info_for_node(
        (__bridge void *)zero_node, cnames, 2);
    CHECK(zero_colors != nil && [zero_colors[@"PrimaryScaler"] isEqualToDictionary:expected_props1] &&
          [zero_colors[@"StillImage"] isEqualToDictionary:expected_props1]);
    CFDictionaryRef back_configs = prop(stream, "VideoOutputConfigurations");
    CHECK(back_configs && CFDictionaryContainsKey(back_configs, CFSTR("PrimaryScaler")) &&
          CFDictionaryContainsKey(back_configs, CFSTR("StillImageRaw")));
    const struct stream_class *sc = sv->derived;
    const struct device_class *dc = vt(device)->derived;
    CHECK(sc->version == 2 && dc->version == 3);
    CHECK(sc->start(stream) == 0);          // frames are given once the graph starts; the reader opens the node
    for (int i = 0; i < 300 && given == 0; i++) usleep(10000);
    CHECK(given >= 1);
    CHECK(y_left == 0 && y_right == 31 * 2 * 4 && c == 128);   // column 62 of 64 at x = 31 of 32
    CHECK(sc->stop(stream) == 0);
    // Torch UI plumbing: quantized 20% steps + deduplication + ONEIOS_CAMERA_TORCH written through the stand-in node.
    int node_fd = open(node, O_RDWR);
    CHECK(node_fd >= 0 && ftruncate(node_fd, 0) == 0);
    CHECK(sv->base->set(stream, CFSTR("TorchLevel"), (__bridge CFTypeRef)@0.75) == 0);
    CHECK([((__bridge_transfer NSNumber *)prop(stream, "TorchActive")) boolValue] == YES);
    CHECK([((__bridge_transfer NSNumber *)prop(stream, "TorchLevel")) doubleValue] == 0.75);
    struct oneios_camera_command tcmd = {};
    CHECK(pread(node_fd, &tcmd, sizeof tcmd, 0) == (ssize_t)sizeof tcmd &&
          tcmd.command == ONEIOS_CAMERA_TORCH && tcmd.a == ONEIOS_CAMERA_WIDE && tcmd.b == 800);
    CHECK(ftruncate(node_fd, 0) == 0);
    CHECK(sv->base->set(stream, CFSTR("TorchLevel"), (__bridge CFTypeRef)@0.70) == 0);
    CHECK([((__bridge_transfer NSNumber *)prop(stream, "TorchLevel")) doubleValue] == 0.70);
    CHECK(pread(node_fd, &tcmd, sizeof tcmd, 0) == 0);
    CHECK(sv->base->set(stream, CFSTR("TorchLevel"), (__bridge CFTypeRef)@0.50) == 0);
    CHECK(pread(node_fd, &tcmd, sizeof tcmd, 0) == (ssize_t)sizeof tcmd &&
          tcmd.command == ONEIOS_CAMERA_TORCH && tcmd.a == ONEIOS_CAMERA_WIDE && tcmd.b == 600);
    CHECK(ftruncate(node_fd, 0) == 0);
    CHECK(sv->base->set(stream, CFSTR("TorchLevel"), (__bridge CFTypeRef)@0.0) == 0);
    CHECK([((__bridge_transfer NSNumber *)prop(stream, "TorchActive")) boolValue] == NO);
    CHECK(pread(node_fd, &tcmd, sizeof tcmd, 0) == (ssize_t)sizeof tcmd &&
          tcmd.command == ONEIOS_CAMERA_TORCH && tcmd.a == ONEIOS_CAMERA_WIDE && tcmd.b == 0);
    CHECK(ftruncate(node_fd, 0) == 0);
    CHECK(sv->base->set(stream, CFSTR("TorchLevel"), (__bridge CFTypeRef)@0.0) == 0);
    CHECK(pread(node_fd, &tcmd, sizeof tcmd, 0) == 0);
    if (node_fd >= 0) close(node_fd);
    // Bracketed StillImageCaptureNow (2 overrides + ProvidePreBracketedFrame -> 3 frames delivered with sequence metadata).
    __block int still_got = 0;
    __block BOOL pre_seen = NO;
    __block NSMutableArray *seq_nums = [NSMutableArray array];
    void (^still_handler)(CVPixelBufferRef, CMTime) = ^(CVPixelBufferRef pb, CMTime t) {
      (void)t;
      CFStringRef *md_key = dlsym(RTLD_DEFAULT, "kFigCaptureSampleBufferAttachmentKey_MetadataDictionary");
      NSDictionary *md = (md_key && *md_key) ? (__bridge_transfer NSDictionary *)CVBufferCopyAttachment(pb, *md_key, NULL) : nil;
      if (still_got == 0 && md && [md[@"PreBracketingFrame"] boolValue]) pre_seen = YES;
      if (md && md[@"BracketedCaptureSequenceNumber"]) [seq_nums addObject:md[@"BracketedCaptureSequenceNumber"]];
      still_got++;
    };
    NSMutableData *multi = [NSMutableData dataWithLength:2 * sizeof(struct oneios_camera_command)];
    wire.sequence = 10;
    oca_header(&header, &wire, OC_FACING_BACK, mach_absolute_time());
    [multi appendBytes:&header length:sizeof header];
    [multi appendBytes:picture length:sizeof picture];
    CHECK([multi writeToFile:@(node) atomically:NO]);
    int append_fd = open(node, O_WRONLY | O_APPEND);
    CHECK(append_fd >= 0);
    CHECK(sv->base->set(stream, CFSTR("VideoOutputConfigurations"), (__bridge CFTypeRef)@{ @"StillImage": @{ @"BufferPool": (__bridge id)pool } }) == 0);
    CHECK(sv->base->set(stream, CFSTR("VideoOutputHandlers"), (__bridge CFTypeRef)@{ @"StillImage": @{ @"PixelBufferHandler": still_handler } }) == 0);
    CHECK(sv->base->set(stream, CFSTR("VideoOutputsEnabled"), (__bridge CFTypeRef)@{ @"PrimaryScaler": @NO, @"StillImage": @YES }) == 0);
    CHECK(sv->base->set(stream, CFSTR("StillImageCaptureNow"), (__bridge CFTypeRef)@{
          @"BracketedCaptureOverrides": @[ @{ @"ExposureBias": @-1.0 }, @{ @"ExposureBias": @0.0 } ],
          @"ProvidePreBracketedFrame": @YES }) == 0);
    CHECK(sc->start(stream) == 0);
    for (int f = 1; f < 3; f++) {
      for (int i = 0; i < 300 && still_got < f; i++) usleep(10000);
      wire.sequence = (uint64_t)(10 + f);
      oca_header(&header, &wire, OC_FACING_BACK, mach_absolute_time());
      CHECK(write(append_fd, &header, sizeof header) == (ssize_t)sizeof header &&
            write(append_fd, picture, sizeof picture) == (ssize_t)sizeof picture);
    }
    for (int i = 0; i < 300 && still_got < 3; i++) usleep(10000);
    if (append_fd >= 0) close(append_fd);
    CHECK(still_got == 3);
    CHECK(pre_seen == YES);
    CHECK([seq_nums isEqualToArray:(@[@1, @2, @3])]);
    CHECK(sc->stop(stream) == 0);
    CHECK(dc->request(device, streams, NULL) == 0 && dc->relinquish(device, streams, NULL) == 0);
    CHECK(sc->stop(stream) == 0);
    CFRelease(device);
    // The scalers alone: 420v levels and BGRA.
    uint8_t y[4 * 4], cc[2 * 4], bgra[4 * 4 * 4];
    CHECK(oneios_camera_scale_nv12(&header, picture, y, 4, cc, 4, 4, 4, true) == 0 && y[0] == 16 && cc[0] == (uint8_t)(16 + 128 * 224 / 255));
    CHECK(oneios_camera_scale_bgra(&header, picture, bgra, 16, 4, 4) == 0 && bgra[3] == 255 && bgra[4 * 2 + 1] == bgra[4 * 2]);
    CHECK(oneios_camera_scale_nv12(&header, picture, y, 2, cc, 4, 4, 4, false) == -EINVAL);
  }
  printf("camera device (Mac, macOS CMCapture): %d checks, %d failed\n", checks, failures);
  return failures != 0;
}
