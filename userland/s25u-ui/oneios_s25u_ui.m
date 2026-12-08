// SPDX-License-Identifier: MIT
//
// OneiOS S25 Ultra UI geometry & Dynamic Island alignment dylib (liboneios-s25u-ui.dylib).
//
// Gated strictly via /chosen/xnuhost s25u-ui==1 (from 0124/loader), DYLD_INSERT_LIBRARIES, or
// kern.bootargs `oneios-s25u-ui=1`, and always disabled by `oneios-s25u-ui=0`. Inert on S24 Ultra.

#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
#import <UIKit/UIKit.h>

#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <math.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <os/log.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>

#include "s25u_ui_geometry.h"

static char g_bootargs[2048];
static s25u_process_role_t g_role = S25U_ROLE_NONE;
static BOOL g_hooks_installed = NO;

typedef UIEdgeInsets (*SafeAreaIMP)(id, SEL);
typedef CGFloat (*CornerRadiusIMP)(id, SEL);
typedef void (*SetTransformIMP)(id, SEL, CGAffineTransform);
typedef void (*LayoutSubviewsIMP)(id, SEL);

static SafeAreaIMP g_orig_window_safe_area = NULL;
static CornerRadiusIMP g_orig_screen_corner_radius = NULL;
static SetTransformIMP g_orig_aperture_set_transform = NULL;
static LayoutSubviewsIMP g_orig_aperture_layout_subviews = NULL;
static Class g_hooked_aperture_class = Nil;
static double g_aperture_portrait_dy = 0.0;
static BOOL g_aperture_landscape = NO;
static BOOL g_applying_aperture_transform = NO;
static BOOL g_in_aperture_layout_subviews = NO;

static const char kOneiOSLastRoundedRectKey = 0;
static const char kOneiOSLastRoundedPathKey = 0;

static UIInterfaceOrientation safe_objc_interface_orientation(id obj, const char *sel_name);
static BOOL is_system_aperture_curtain_window(UIWindow *w);
static void round_system_aperture_window(UIWindow *win,
                                         CGRect screenBounds,
                                         BOOL isCurtain,
                                         BOOL *foundPillOut,
                                         CGFloat *maxWidthOut);

@interface OneiOSS25UIslandOverlay : NSObject
@property(nonatomic, strong) UIWindow *window;
@property(nonatomic, strong) UIImageView *pillView;
@property(nonatomic, assign) double pillImageW;
@property(nonatomic, assign) double pillImageH;
@property(nonatomic, assign) double pillImageScale;
@property(nonatomic, strong) UILabel *leftClockLabel;
@property(nonatomic, strong) NSDateFormatter *timeFormatter;
@property(nonatomic, strong) NSTimer *minuteTimer;
@property(nonatomic, assign) BOOL refreshPending;
+ (instancetype)sharedOverlay;
- (void)scheduleRefresh;
- (void)installOrUpdate;
@end

// Read `/chosen/xnuhost/<key>` (4-byte LE u32 == 1) without adding a hard IOKit framework link dep.
static bool read_xnuhost_dt_u32_flag(const char *prop_name) {
    void *iokit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY | RTLD_LOCAL);
    if (!iokit) {
        return false;
    }
    typedef mach_port_t (*GetEntryFn)(mach_port_t, const char *);
    typedef CFTypeRef (*CopyPropFn)(uint32_t, CFStringRef, CFAllocatorRef, uint32_t);
    typedef kern_return_t (*ReleaseFn)(uint32_t);

    GetEntryFn entry_from_path = (GetEntryFn)dlsym(iokit, "IORegistryEntryFromPath");
    CopyPropFn copy_prop = (CopyPropFn)dlsym(iokit, "IORegistryEntryCreateCFProperty");
    ReleaseFn obj_release = (ReleaseFn)dlsym(iokit, "IOObjectRelease");
    if (!entry_from_path || !copy_prop || !obj_release) {
        return false;
    }

    mach_port_t *main_port_ptr = (mach_port_t *)dlsym(iokit, "kIOMainPortDefault");
    mach_port_t main_port = main_port_ptr ? *main_port_ptr : 0;
    uint32_t entry = entry_from_path(main_port, "IODeviceTree:/chosen/xnuhost");
    if (!entry) {
        return false;
    }

    bool active = false;
    CFStringRef key = CFStringCreateWithCString(kCFAllocatorDefault, prop_name, kCFStringEncodingUTF8);
    if (key) {
        CFTypeRef val = copy_prop(entry, key, kCFAllocatorDefault, 0);
        if (val) {
            if (CFGetTypeID(val) == CFDataGetTypeID()) {
                CFDataRef data = (CFDataRef)val;
                if (CFDataGetLength(data) >= 4) {
                    uint32_t v = 0;
                    memcpy(&v, CFDataGetBytePtr(data), sizeof(v));
                    active = (v != 0);
                }
            } else if (CFGetTypeID(val) == CFNumberGetTypeID()) {
                uint32_t v = 0;
                if (CFNumberGetValue((CFNumberRef)val, kCFNumberSInt32Type, &v)) {
                    active = (v != 0);
                }
            }
            CFRelease(val);
        }
        CFRelease(key);
    }
    obj_release(entry);
    return active;
}

static s25u_ui_layout_t current_screen_layout(UIScreen *screen) {
    if (!screen) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        screen = [UIScreen mainScreen];
#pragma clang diagnostic pop
    }
    if (!screen) {
        return s25u_ui_compute_layout(0.0, 0.0, 0.0, g_bootargs);
    }
    CGRect bounds = screen.bounds;
    return s25u_ui_compute_layout(bounds.size.width, bounds.size.height, screen.scale, g_bootargs);
}

static UIEdgeInsets hook_window_safe_area_insets(id self_obj, SEL _cmd) {
    UIEdgeInsets orig = g_orig_window_safe_area ? g_orig_window_safe_area(self_obj, _cmd) : UIEdgeInsetsZero;
    if (![self_obj isKindOfClass:[UIWindow class]]) {
        return orig;
    }
    UIWindow *win = (UIWindow *)self_obj;
    if (g_role == S25U_ROLE_SPRINGBOARD && win == [OneiOSS25UIslandOverlay sharedOverlay].window) {
        return orig;
    }

    UIScreen *screen = win.windowScene ? win.windowScene.screen : nil;
    s25u_ui_layout_t layout = current_screen_layout(screen);
    if (!layout.valid) {
        return orig;
    }

    // Apply only to full-screen root/app windows so popovers/modals/sheets keep their own margins.
    CGRect wf = win.frame;
    if (fabs(wf.size.width - layout.screen_w) > 2.0 || fabs(wf.size.height - layout.screen_h) > 2.0) {
        return orig;
    }

    UIEdgeInsets adjusted = orig;
    if (layout.show_island) {
        if (adjusted.top > 0.0 && adjusted.top < layout.safe_area.top) {
            adjusted.top = layout.safe_area.top;
        }
        if (adjusted.bottom > 0.0 && adjusted.bottom < layout.safe_area.bottom) {
            adjusted.bottom = layout.safe_area.bottom;
        }
    } else {
        // Landscape: keep horizontal edges clear of bezel camera cutout when present.
        if (adjusted.left > 0.0 && adjusted.left < layout.safe_area.left) {
            adjusted.left = layout.safe_area.left;
        }
        if (adjusted.right > 0.0 && adjusted.right < layout.safe_area.right) {
            adjusted.right = layout.safe_area.right;
        }
        if (adjusted.bottom > 0.0 && adjusted.bottom < layout.safe_area.bottom) {
            adjusted.bottom = layout.safe_area.bottom;
        }
    }
    return adjusted;
}

static CGFloat hook_screen_display_corner_radius(id self_obj, SEL _cmd) {
    CGFloat orig = g_orig_screen_corner_radius ? g_orig_screen_corner_radius(self_obj, _cmd) : 0.0;
    if (![self_obj isKindOfClass:[UIScreen class]]) {
        return orig;
    }
    s25u_ui_layout_t layout = current_screen_layout((UIScreen *)self_obj);
    if (!layout.valid) {
        return orig;
    }
    // Replace missing (0) or fallback WatchKit/ProMax corner radii with S25U's measured physical corners.
    if (orig <= 1.0 || fabs(orig - 44.0) < 0.5 || fabs(orig - 62.0) < 0.5) {
        return (CGFloat)layout.corner_radius;
    }
    return orig;
}

static BOOL is_identity_or_near(CGAffineTransform t) {
    return fabs(t.a - 1.0) < 1e-4 && fabs(t.b) < 1e-4 &&
           fabs(t.c) < 1e-4 && fabs(t.d - 1.0) < 1e-4 &&
           fabs(t.tx) < 1e-4 && fabs(t.ty) < 1e-4;
}

static void hook_aperture_set_transform(id self_obj, SEL _cmd, CGAffineTransform transform) {
    CGAffineTransform target = transform;
    if (!g_applying_aperture_transform && g_aperture_portrait_dy > 0.0 &&
        g_hooked_aperture_class && [self_obj isKindOfClass:g_hooked_aperture_class] &&
        is_identity_or_near(transform)) {
        target = CGAffineTransformMakeTranslation(0.0, -g_aperture_portrait_dy);
    }
    if (g_orig_aperture_set_transform) {
        g_orig_aperture_set_transform(self_obj, _cmd, target);
    }
}

static void hook_aperture_layout_subviews(id self_obj, SEL _cmd) {
    if (g_orig_aperture_layout_subviews) {
        g_orig_aperture_layout_subviews(self_obj, _cmd);
    }
    if (g_in_aperture_layout_subviews || ![self_obj isKindOfClass:[UIWindow class]]) {
        return;
    }
    UIWindow *win = (UIWindow *)self_obj;
    if (win.hidden || win.alpha < 0.05) {
        return;
    }
    g_in_aperture_layout_subviews = YES;

    UIApplication *app = [UIApplication sharedApplication];
    UIInterfaceOrientation appActiveOrient = safe_objc_interface_orientation(app, "activeInterfaceOrientation");
    UIScreen *screen = win.windowScene ? win.windowScene.screen : nil;
    s25u_ui_layout_t layout = current_screen_layout(screen);
    BOOL isLandscape = NO;
    if (UIInterfaceOrientationIsLandscape(appActiveOrient)) {
        isLandscape = YES;
    } else if (layout.valid && !layout.show_island) {
        isLandscape = YES;
    } else if (win.bounds.size.width > win.bounds.size.height) {
        isLandscape = YES;
    } else if (appActiveOrient == UIInterfaceOrientationUnknown && g_aperture_landscape) {
        isLandscape = YES;
    }

    BOOL isCurtain = is_system_aperture_curtain_window(win);
    if (!isLandscape) {
        BOOL dummyFound = NO;
        CGFloat dummyW = 0.0;
        round_system_aperture_window(win, win.bounds, isCurtain, &dummyFound, &dummyW);
    } else if (isCurtain) {
        if (win.alpha > 0.01) {
            win.alpha = 0.0;
        }
    } else if (win.bounds.size.width <= win.bounds.size.height) {
        BOOL dummyFound = NO;
        CGFloat dummyW = 0.0;
        round_system_aperture_window(win, win.bounds, NO, &dummyFound, &dummyW);
    }

    g_in_aperture_layout_subviews = NO;
}

static void install_aperture_window_hook_once(Class candidate) {
    if (g_hooked_aperture_class) {
        return;
    }
    Class ui_win_cls = [UIWindow class];
    Class ap_cls = objc_getClass("SBSystemApertureWindow");
    if (!ap_cls && candidate && candidate != ui_win_cls && [candidate isSubclassOfClass:ui_win_cls]) {
        ap_cls = candidate;
    }
    if (!ap_cls || ap_cls == ui_win_cls || ![ap_cls isSubclassOfClass:ui_win_cls]) {
        return;
    }

    SEL tx_sel = @selector(setTransform:);
    Method tx_m = class_getInstanceMethod(ap_cls, tx_sel);
    const char *tx_enc = tx_m ? method_getTypeEncoding(tx_m) : NULL;
    if (tx_m && tx_enc && tx_enc[0] == 'v' && strstr(tx_enc, "CGAffineTransform") != NULL) {
        IMP tx_orig = method_getImplementation(tx_m);
        if (tx_orig) {
            g_orig_aperture_set_transform = (SetTransformIMP)tx_orig;
            if (!class_addMethod(ap_cls, tx_sel, (IMP)hook_aperture_set_transform, tx_enc)) {
                method_setImplementation(tx_m, (IMP)hook_aperture_set_transform);
            }
        }
    }

    SEL ls_sel = @selector(layoutSubviews);
    Method ls_m = class_getInstanceMethod(ap_cls, ls_sel);
    const char *ls_enc = ls_m ? method_getTypeEncoding(ls_m) : NULL;
    if (ls_m && ls_enc && ls_enc[0] == 'v') {
        IMP ls_orig = method_getImplementation(ls_m);
        if (ls_orig) {
            g_orig_aperture_layout_subviews = (LayoutSubviewsIMP)ls_orig;
            if (!class_addMethod(ap_cls, ls_sel, (IMP)hook_aperture_layout_subviews, ls_enc)) {
                method_setImplementation(ls_m, (IMP)hook_aperture_layout_subviews);
            }
        }
    }

    g_hooked_aperture_class = ap_cls;
}

static void install_uikit_hooks_once(void) {
    if (g_hooks_installed) {
        return;
    }
    Class win_cls = objc_getClass("UIWindow");
    if (win_cls) {
        Method m = class_getInstanceMethod(win_cls, @selector(safeAreaInsets));
        const char *enc = m ? method_getTypeEncoding(m) : NULL;
        if (m && enc && strncmp(enc, "{UIEdgeInsets", 13) == 0) {
            g_orig_window_safe_area = (SafeAreaIMP)method_getImplementation(m);
            method_setImplementation(m, (IMP)hook_window_safe_area_insets);
        }
    }
    Class scr_cls = objc_getClass("UIScreen");
    if (scr_cls) {
        SEL cr_sel = sel_registerName("_displayCornerRadius");
        Method m = class_getInstanceMethod(scr_cls, cr_sel);
        const char *enc = m ? method_getTypeEncoding(m) : NULL;
        if (m && enc && enc[0] == 'd') {
            g_orig_screen_corner_radius = (CornerRadiusIMP)method_getImplementation(m);
            method_setImplementation(m, (IMP)hook_screen_display_corner_radius);
        }
    }
    if (g_role == S25U_ROLE_SPRINGBOARD) {
        install_aperture_window_hook_once(Nil);
    }
    g_hooks_installed = YES;
}

static id safe_objc_object_getter(id obj, const char *sel_name) {
    if (!obj || !sel_name) {
        return nil;
    }
    SEL sel = sel_registerName(sel_name);
    Method m = class_getInstanceMethod(object_getClass(obj), sel);
    const char *enc = m ? method_getTypeEncoding(m) : NULL;
    if (!m || !enc || enc[0] != '@') {
        return nil;
    }
    return ((id (*)(id, SEL))objc_msgSend)(obj, sel);
}

static UIInterfaceOrientation safe_objc_interface_orientation(id obj, const char *sel_name) {
    if (!obj || !sel_name) {
        return UIInterfaceOrientationUnknown;
    }
    SEL sel = sel_registerName(sel_name);
    if (![obj respondsToSelector:sel]) {
        return UIInterfaceOrientationUnknown;
    }
    Method m = class_getInstanceMethod(object_getClass(obj), sel);
    const char *enc = m ? method_getTypeEncoding(m) : NULL;
    if (!m || !enc || (enc[0] != 'q' && enc[0] != 'l' && enc[0] != 'i')) {
        return UIInterfaceOrientationUnknown;
    }
    return (UIInterfaceOrientation)((long (*)(id, SEL))objc_msgSend)(obj, sel);
}

// Shallow bounded scan of SBStatusBarWindow to detect whether SystemStatusUI already renders
// a visible clock in the left ear (`x < island_left_x`), track any other visible left-ear
// text right edge (`occupiedMaxX`, e.g. `CARRIER`), and inspect active status ink color.
static void inspect_status_bar_tree(UIView *view, UIView *rootWin, double islandLeftX,
                                    BOOL *foundClock, double *occupiedMaxX,
                                    UIColor **sampledInk, NSUInteger *budget) {
    if (!view || *budget == 0 || view.hidden || view.alpha < 0.05) {
        return;
    }
    (*budget)--;

    NSString *txt = nil;
    if ([view isKindOfClass:[UILabel class]]) {
        UILabel *lbl = (UILabel *)view;
        txt = lbl.text ?: lbl.attributedText.string;
        CGRect f = [view convertRect:view.bounds toView:rootWin];
        if (lbl.textColor && !*sampledInk && f.size.width >= 6.0 && f.size.height >= 6.0) {
            *sampledInk = lbl.textColor;
        }
    } else {
        id txtObj = safe_objc_object_getter(view, "text");
        if ([txtObj isKindOfClass:[NSString class]]) {
            txt = (NSString *)txtObj;
        } else {
            id attrObj = safe_objc_object_getter(view, "attributedText");
            if ([attrObj isKindOfClass:[NSAttributedString class]]) {
                txt = ((NSAttributedString *)attrObj).string;
            }
        }
    }
    if (txt && txt.length > 0 && txt.length <= 32) {
        CGRect f = [view convertRect:view.bounds toView:rootWin];
        if (f.origin.x < islandLeftX && f.origin.y < 70.0 && f.size.width >= 4.0 && f.size.height >= 6.0) {
            if (txt.length >= 4 && txt.length <= 16 &&
                [txt rangeOfString:@":"].location != NSNotFound &&
                f.size.width >= 14.0 && f.size.height >= 8.0) {
                *foundClock = YES;
            } else if (occupiedMaxX) {
                double maxX = (double)CGRectGetMaxX(f);
                if (maxX > *occupiedMaxX) {
                    *occupiedMaxX = maxX;
                }
            }
        }
    }
    if (!*sampledInk) {
        id fgObj = safe_objc_object_getter(view, "foregroundColor");
        if ([fgObj isKindOfClass:[UIColor class]] && ![(UIColor *)fgObj isEqual:[UIColor clearColor]]) {
            *sampledInk = (UIColor *)fgObj;
        }
    }
    if (!*sampledInk && view.tintColor &&
        ![view.tintColor isEqual:[UIColor clearColor]] &&
        ![NSStringFromClass([view class]) isEqualToString:@"SBStatusBarWindow"]) {
        CGRect f = [view convertRect:view.bounds toView:rootWin];
        if (f.origin.y < 60.0 && f.size.width >= 6.0 && f.size.height >= 6.0 && f.size.width < 120.0) {
            *sampledInk = view.tintColor;
        }
    }

    for (UIView *sub in view.subviews) {
        if (*foundClock && *sampledInk) {
            break;
        }
        inspect_status_bar_tree(sub, rootWin, islandLeftX, foundClock, occupiedMaxX, sampledInk, budget);
    }
}

static BOOL layer_has_aperture_pill(CALayer *layer, NSUInteger depth, NSUInteger *budget, CGFloat *maxWidthOut) {
    if (!layer || *budget == 0 || layer.hidden || layer.opacity < 0.05f || depth > 2) {
        return NO;
    }
    (*budget)--;
    CGRect b = layer.bounds;
    if (b.size.width >= 30.0 && b.size.width <= 460.0 &&
        b.size.height >= 24.0 && b.size.height <= 220.0 &&
        layer.cornerRadius >= 10.0) {
        if (maxWidthOut && b.size.width > *maxWidthOut) {
            *maxWidthOut = b.size.width;
        }
        return YES;
    }
    if (depth == 2) {
        return NO;
    }
    for (CALayer *sub in layer.sublayers) {
        if (*budget == 0) {
            break;
        }
        if (sub.delegate && [sub.delegate isKindOfClass:[UIView class]]) {
            continue;
        }
        if (layer_has_aperture_pill(sub, depth + 1, budget, maxWidthOut)) {
            return YES;
        }
    }
    return NO;
}

static BOOL window_has_visible_aperture_pill(UIView *view, NSUInteger *budget, CGFloat *maxWidthOut) {
    if (!view || *budget == 0 || view.hidden || view.alpha < 0.05) {
        return NO;
    }
    (*budget)--;
    if (layer_has_aperture_pill(view.layer, 0, budget, maxWidthOut)) {
        return YES;
    }
    for (UIView *sub in view.subviews) {
        if (window_has_visible_aperture_pill(sub, budget, maxWidthOut)) {
            return YES;
        }
    }
    return NO;
}

static BOOL is_system_aperture_scene(UIScene *scene) {
    if (!scene) {
        return NO;
    }
    NSString *cls = NSStringFromClass([scene class]);
    if (cls && [cls rangeOfString:@"SystemAperture" options:NSCaseInsensitiveSearch].location != NSNotFound) {
        return YES;
    }
    NSString *pid = scene.session.persistentIdentifier;
    if (pid && [pid rangeOfString:@"systemAperture" options:NSCaseInsensitiveSearch].location != NSNotFound) {
        return YES;
    }
    return NO;
}

static BOOL is_system_aperture_window(UIWindow *w) {
    if (!w) {
        return NO;
    }
    Class ap_cls = g_hooked_aperture_class ?: objc_getClass("SBSystemApertureWindow");
    if (ap_cls && [w isKindOfClass:ap_cls]) {
        return YES;
    }
    NSString *cls = NSStringFromClass([w class]);
    return cls && [cls containsString:@"SBSystemApertureWindow"];
}

static BOOL is_system_aperture_curtain_window(UIWindow *w) {
    if (!w) {
        return NO;
    }
    UIWindowScene *ws = w.windowScene;
    if (ws) {
        NSString *sceneCls = NSStringFromClass([ws class]);
        if (sceneCls &&
            [sceneCls rangeOfString:@"Curtain" options:NSCaseInsensitiveSearch].location != NSNotFound) {
            return YES;
        }
        NSString *pid = ws.session.persistentIdentifier;
        if (pid &&
            [pid rangeOfString:@"Curtain" options:NSCaseInsensitiveSearch].location != NSNotFound) {
            return YES;
        }
    }
    NSString *desc = [w description];
    if (desc && [desc rangeOfString:@"Super High Level" options:NSCaseInsensitiveSearch].location != NSNotFound) {
        return YES;
    }
    return NO;
}

static CGRect convert_layer_rect_to_window(CALayer *layer, CALayer *ownerLayer, UIWindow *win, CGRect localRect) {
    if (!layer || !win) {
        return CGRectNull;
    }
    if (layer == win.layer) {
        return localRect;
    }
    if (layer.superlayer != nil) {
        return [win.layer convertRect:localRect fromLayer:layer];
    }
    if (ownerLayer != nil) {
        CGRect mf = layer.frame;
        CGRect mb = layer.bounds;
        CGFloat sx = (mb.size.width > 0.0) ? (mf.size.width / mb.size.width) : 1.0;
        CGFloat sy = (mb.size.height > 0.0) ? (mf.size.height / mb.size.height) : 1.0;
        CGRect inOwner = CGRectMake(mf.origin.x + (localRect.origin.x - mb.origin.x) * sx,
                                    mf.origin.y + (localRect.origin.y - mb.origin.y) * sy,
                                    localRect.size.width * sx,
                                    localRect.size.height * sy);
        return (ownerLayer == win.layer) ? inOwner : [win.layer convertRect:inOwner fromLayer:ownerLayer];
    }
    return [win.layer convertRect:localRect fromLayer:layer];
}

static void log_aperture_node_once(BOOL isCurtain,
                                   Class cls,
                                   CGRect rect,
                                   CGFloat oldCR,
                                   CGFloat newCR,
                                   BOOL masks,
                                   BOOL hasMask,
                                   BOOL isShape,
                                   CGFloat bgAlpha) {
    static NSMutableSet<NSString *> *s_logged = nil;
    static NSUInteger s_log_count = 0;
    if (s_log_count >= 16) {
        return;
    }
    if (!s_logged) {
        s_logged = [[NSMutableSet alloc] init];
    }
    NSString *clsName = cls ? NSStringFromClass(cls) : @"?";
    BOOL changed = fabs(newCR - oldCR) > 0.1;
    NSString *baseKey = [NSString stringWithFormat:@"%d|%@|%.1f|%.1f",
                                                   isCurtain ? 1 : 0,
                                                   clsName,
                                                   (double)rect.size.width,
                                                   (double)rect.size.height];
    NSString *modKey = [baseKey stringByAppendingString:@"|mod"];
    NSString *checkKey = changed ? modKey : baseKey;
    if ([s_logged containsObject:checkKey]) {
        return;
    }
    [s_logged addObject:checkKey];
    if (changed) {
        [s_logged addObject:baseKey];
    }
    s_log_count++;
    os_log(OS_LOG_DEFAULT,
           "oneios-s25u-ui: aperture-node curtain=%d cls=%{public}@ rect=(%.1f,%.1f %.1fx%.1f) cr=%.1f->%.1f masks=%d hasMask=%d shape=%d bgA=%.2f",
           isCurtain ? 1 : 0,
           clsName,
           (double)rect.origin.x, (double)rect.origin.y,
           (double)rect.size.width, (double)rect.size.height,
           (double)oldCR, (double)newCR,
           masks ? 1 : 0,
           hasMask ? 1 : 0,
           isShape ? 1 : 0,
           (double)bgAlpha);
}

static void round_system_aperture_layer(CALayer *layer,
                                        CALayer *ownerLayer,
                                        UIWindow *win,
                                        CGRect coordBounds,
                                        BOOL isCurtain,
                                        NSUInteger depth,
                                        NSUInteger *budget,
                                        NSMutableSet<NSValue *> *visited,
                                        BOOL *foundPillOut,
                                        CGFloat *maxWidthOut) {
    if (!layer || !win || !budget || *budget == 0 || depth > 12) {
        return;
    }
    NSValue *visitKey = [NSValue valueWithPointer:(__bridge const void *)layer];
    if ([visited containsObject:visitKey]) {
        return;
    }
    [visited addObject:visitKey];

    UIView *view = nil;
    if (layer.delegate && [layer.delegate isKindOfClass:[UIView class]]) {
        UIView *candidateView = (UIView *)layer.delegate;
        if (candidateView.layer == layer) {
            view = candidateView;
        }
    }
    if (layer.hidden || layer.opacity < 0.05f) {
        return;
    }
    if (view && (view.hidden || view.alpha < 0.05)) {
        return;
    }
    (*budget)--;

    BOOL isShape = [layer isKindOfClass:[CAShapeLayer class]];
    BOOL shapeMatched = NO;
    CGRect pbWin = CGRectZero;
    CGFloat shapeOldCR = layer.cornerRadius;
    if (isShape) {
        CAShapeLayer *shape = (CAShapeLayer *)layer;
        if (shape.path != NULL) {
            CGRect pbLocal = CGPathGetPathBoundingBox(shape.path);
            if (!CGRectIsNull(pbLocal) && !CGRectIsEmpty(pbLocal)) {
                pbWin = convert_layer_rect_to_window(shape, ownerLayer, win, pbLocal);
                if (!CGRectIsNull(pbWin) &&
                    s25u_ui_is_island_rect((double)pbWin.origin.x, (double)pbWin.origin.y,
                                           (double)pbWin.size.width, (double)pbWin.size.height,
                                           (double)coordBounds.size.width, (double)coordBounds.size.height)) {
                    shapeMatched = YES;
                    if (foundPillOut) {
                        *foundPillOut = YES;
                    }
                    if (maxWidthOut && pbWin.size.width > *maxWidthOut) {
                        *maxWidthOut = pbWin.size.width;
                    }
                    NSValue *prevVal = objc_getAssociatedObject(shape, &kOneiOSLastRoundedRectKey);
                    id prevPathObj = objc_getAssociatedObject(shape, &kOneiOSLastRoundedPathKey);
                    BOOL rectMatches = NO;
                    if ([prevVal isKindOfClass:[NSValue class]]) {
                        CGRect prev = [prevVal CGRectValue];
                        if (fabs(prev.origin.x - pbLocal.origin.x) <= 0.1 &&
                            fabs(prev.origin.y - pbLocal.origin.y) <= 0.1 &&
                            fabs(prev.size.width - pbLocal.size.width) <= 0.1 &&
                            fabs(prev.size.height - pbLocal.size.height) <= 0.1) {
                            rectMatches = YES;
                        }
                    }
                    BOOL pathMatches = (prevPathObj != nil) &&
                        (shape.path == (__bridge CGPathRef)prevPathObj ||
                         CGPathEqualToPath(shape.path, (__bridge CGPathRef)prevPathObj));
                    if (!(rectMatches && pathMatches)) {
                        CGFloat r = (CGFloat)s25u_ui_pill_corner_radius((double)pbLocal.size.width,
                                                                         (double)pbLocal.size.height);
                        if (2.0 * r > pbLocal.size.width) {
                            r = pbLocal.size.width * (CGFloat)0.5;
                        }
                        if (2.0 * r > pbLocal.size.height) {
                            r = pbLocal.size.height * (CGFloat)0.5;
                        }
                        if (r > 0.0) {
                            CGPathRef rounded = CGPathCreateWithRoundedRect(pbLocal, r, r, NULL);
                            if (rounded) {
                                [CATransaction begin];
                                [CATransaction setDisableActions:YES];
                                shape.path = rounded;
                                [CATransaction commit];
                                objc_setAssociatedObject(shape, &kOneiOSLastRoundedRectKey,
                                                         [NSValue valueWithCGRect:pbLocal],
                                                         OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                                objc_setAssociatedObject(shape, &kOneiOSLastRoundedPathKey,
                                                         (__bridge id)rounded,
                                                         OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                                CGPathRelease(rounded);
                            }
                        }
                    }
                }
            }
        }
    }

    CGRect rect = convert_layer_rect_to_window(layer, ownerLayer, win, layer.bounds);
    CGFloat oldCR = layer.cornerRadius;
    CGFloat bgAlpha = layer.backgroundColor ? CGColorGetAlpha(layer.backgroundColor) : 0.0;
    if (!CGRectIsNull(rect) && !CGRectIsEmpty(rect) &&
        s25u_ui_is_island_rect((double)rect.origin.x, (double)rect.origin.y,
                               (double)rect.size.width, (double)rect.size.height,
                               (double)coordBounds.size.width, (double)coordBounds.size.height)) {
        if (foundPillOut) {
            *foundPillOut = YES;
        }
        if (maxWidthOut && rect.size.width > *maxWidthOut) {
            *maxWidthOut = rect.size.width;
        }
        CGFloat targetR = (CGFloat)s25u_ui_pill_corner_radius((double)rect.size.width,
                                                               (double)rect.size.height);
        BOOL hasVisibleContent =
            (bgAlpha > 0.01) ||
            (layer.contents != nil) ||
            isCurtain ||
            (layer.cornerRadius > 0.0) ||
            (layer.sublayers.count > 0);
        if (hasVisibleContent && (layer.cornerRadius < targetR - 0.5 || !layer.masksToBounds)) {
            [CATransaction begin];
            [CATransaction setDisableActions:YES];
            layer.cornerRadius = targetR;
            layer.cornerCurve = kCACornerCurveCircular;
            layer.masksToBounds = YES;
            if (view) {
                view.clipsToBounds = YES;
            }
            [CATransaction commit];
        }
        log_aperture_node_once(isCurtain, view ? [view class] : [layer class],
                               rect, oldCR, layer.cornerRadius,
                               layer.masksToBounds, (layer.mask != nil),
                               isShape, bgAlpha);
    } else if (shapeMatched) {
        CGFloat shapeR = (CGFloat)s25u_ui_pill_corner_radius((double)pbWin.size.width,
                                                              (double)pbWin.size.height);
        log_aperture_node_once(isCurtain, view ? [view class] : [layer class],
                               pbWin, shapeOldCR, shapeR,
                               layer.masksToBounds, (layer.mask != nil),
                               YES, bgAlpha);
    }

    if (layer.mask && *budget > 0) {
        round_system_aperture_layer(layer.mask, layer, win, coordBounds, isCurtain,
                                    depth + 1, budget, visited, foundPillOut, maxWidthOut);
    }

    NSArray<CALayer *> *sublayers = [layer.sublayers copy];
    for (CALayer *sub in sublayers) {
        if (*budget == 0) {
            break;
        }
        round_system_aperture_layer(sub, nil, win, coordBounds, isCurtain,
                                    depth + 1, budget, visited, foundPillOut, maxWidthOut);
    }

    if (view) {
        NSArray<UIView *> *subviews = [view.subviews copy];
        for (UIView *subView in subviews) {
            if (*budget == 0) {
                break;
            }
            if (subView.hidden || subView.alpha < 0.05) {
                continue;
            }
            round_system_aperture_layer(subView.layer, nil, win, coordBounds, isCurtain,
                                        depth + 1, budget, visited, foundPillOut, maxWidthOut);
        }
    }
}

static void round_system_aperture_window(UIWindow *win,
                                         CGRect screenBounds,
                                         BOOL isCurtain,
                                         BOOL *foundPillOut,
                                         CGFloat *maxWidthOut) {
    if (!win || win.hidden || win.alpha < 0.05) {
        return;
    }
    NSUInteger budget = 2048;
    NSMutableSet<NSValue *> *visited = [[NSMutableSet alloc] init];
    CGRect coordBounds = (win.bounds.size.width >= 300.0 && win.bounds.size.height >= 300.0)
        ? win.bounds
        : screenBounds;
    round_system_aperture_layer(win.layer, nil, win, coordBounds, isCurtain,
                                0, &budget, visited, foundPillOut, maxWidthOut);
}

static void apply_aperture_windows_state(double shiftPt,
                                         BOOL isLandscape,
                                         CGRect screenBounds,
                                         BOOL *nativeApertureOut,
                                         CGFloat *apertureLevelOut,
                                         CGFloat *apertureMaxWidthOut) {
    g_aperture_landscape = isLandscape;
    g_aperture_portrait_dy = (!isLandscape && shiftPt > 0.0) ? shiftPt : 0.0;
    CGAffineTransform desired = (g_aperture_portrait_dy > 0.0)
        ? CGAffineTransformMakeTranslation(0.0, -g_aperture_portrait_dy)
        : CGAffineTransformIdentity;
    NSSet<UIScene *> *scenes = [[UIApplication sharedApplication] connectedScenes];
    for (UIScene *s in scenes) {
        if (![s isKindOfClass:[UIWindowScene class]]) {
            continue;
        }
        for (UIWindow *w in ((UIWindowScene *)s).windows) {
            if (!is_system_aperture_window(w)) {
                continue;
            }
            install_aperture_window_hook_once([w class]);
            BOOL isCurtain = is_system_aperture_curtain_window(w);
            if (isCurtain) {
                CGFloat targetAlpha = isLandscape ? 0.0 : 1.0;
                if (fabs(w.alpha - targetAlpha) > 0.01) {
                    w.alpha = targetAlpha;
                }
            }
            if (!CGAffineTransformEqualToTransform(w.transform, desired)) {
                g_applying_aperture_transform = YES;
                w.transform = desired;
                g_applying_aperture_transform = NO;
            }
            if (!isLandscape && !w.hidden && w.alpha >= 0.05) {
                BOOL winFound = NO;
                CGFloat winMaxW = 0.0;
                round_system_aperture_window(w, screenBounds, isCurtain, &winFound, &winMaxW);
                if (winFound) {
                    if (nativeApertureOut) {
                        *nativeApertureOut = YES;
                    }
                    if (apertureLevelOut && w.windowLevel > *apertureLevelOut) {
                        *apertureLevelOut = w.windowLevel;
                    }
                    if (apertureMaxWidthOut && winMaxW > *apertureMaxWidthOut) {
                        *apertureMaxWidthOut = winMaxW;
                    }
                }
            } else if (isLandscape && !isCurtain && !w.hidden && w.alpha >= 0.05 &&
                       w.bounds.size.width <= w.bounds.size.height) {
                BOOL winFound = NO;
                CGFloat winMaxW = 0.0;
                round_system_aperture_window(w, screenBounds, NO, &winFound, &winMaxW);
            }
        }
    }
}

@interface OneiOSS25URootViewController : UIViewController
@end

@implementation OneiOSS25URootViewController
- (UIInterfaceOrientationMask)supportedInterfaceOrientations {
    return UIInterfaceOrientationMaskPortrait;
}
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-implementations"
- (BOOL)shouldAutorotate {
    return NO;
}
#pragma clang diagnostic pop
- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    [[OneiOSS25UIslandOverlay sharedOverlay] scheduleRefresh];
}
- (void)viewWillTransitionToSize:(CGSize)size
       withTransitionCoordinator:(id<UIViewControllerTransitionCoordinator>)coordinator {
    [super viewWillTransitionToSize:size withTransitionCoordinator:coordinator];
    [[OneiOSS25UIslandOverlay sharedOverlay] scheduleRefresh];
}
@end

static UIImage *create_island_pill_image(double pillW, double pillH, double renderScale) {
    if (pillW <= 0.0 || pillH <= 0.0 || renderScale <= 0.0) {
        return nil;
    }
    size_t pxW = (size_t)llround(pillW * renderScale);
    size_t pxH = (size_t)llround(pillH * renderScale);
    if (pxW == 0 || pxH == 0) {
        return nil;
    }
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    if (!cs) {
        return nil;
    }
    CGContextRef ctx = CGBitmapContextCreate(
        NULL,
        pxW,
        pxH,
        8,
        pxW * 4,
        cs,
        (CGBitmapInfo)kCGImageAlphaPremultipliedLast | (CGBitmapInfo)kCGBitmapByteOrder32Big);
    CGColorSpaceRelease(cs);
    if (!ctx) {
        return nil;
    }

    CGRect pxRect = CGRectMake(0.0, 0.0, (CGFloat)pxW, (CGFloat)pxH);
    CGContextClearRect(ctx, pxRect);
    CGContextSetAllowsAntialiasing(ctx, true);
    CGContextSetShouldAntialias(ctx, true);

    CGFloat pxR = fmin((CGFloat)pxW, (CGFloat)pxH) * (CGFloat)0.5;
    CGPathRef path = CGPathCreateWithRoundedRect(pxRect, pxR, pxR, NULL);
    if (path) {
        // Use near-black #030303 instead of pure monochrome (0,0,0) so CoreAnimation/Metal
        // retains full 4-channel RGBA8888 alpha without taking a 1-channel A8/XR10 path.
        CGContextSetRGBFillColor(ctx, 0.01, 0.01, 0.01, 1.0);
        CGContextAddPath(ctx, path);
        CGContextFillPath(ctx);
        CGPathRelease(path);
    }

    CGImageRef cg = CGBitmapContextCreateImage(ctx);
    CGContextRelease(ctx);
    if (!cg) {
        return nil;
    }
    UIImage *img = [UIImage imageWithCGImage:cg scale:(CGFloat)renderScale orientation:UIImageOrientationUp];
    CGImageRelease(cg);
    return img;
}

@implementation OneiOSS25UIslandOverlay

+ (instancetype)sharedOverlay {
    static OneiOSS25UIslandOverlay *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[OneiOSS25UIslandOverlay alloc] init];
        instance.timeFormatter = [[NSDateFormatter alloc] init];
        instance.timeFormatter.locale = [NSLocale autoupdatingCurrentLocale];
        [instance.timeFormatter setLocalizedDateFormatFromTemplate:@"j:mm"];
    });
    return instance;
}

- (UIWindowScene *)activeMainWindowScene {
    NSSet<UIScene *> *scenes = [[UIApplication sharedApplication] connectedScenes];
    UIWindowScene *statusBarScene = nil;
    UIWindowScene *activeFallback = nil;
    UIWindowScene *anyFallback = nil;
    for (UIScene *scene in scenes) {
        if (![scene isKindOfClass:[UIWindowScene class]] || is_system_aperture_scene(scene)) {
            continue;
        }
        UIWindowScene *ws = (UIWindowScene *)scene;
        BOOL hasStatusBar = NO;
        for (UIWindow *w in ws.windows) {
            if ([NSStringFromClass([w class]) containsString:@"StatusBarWindow"]) {
                hasStatusBar = YES;
                break;
            }
        }
        if (hasStatusBar) {
            if (ws.activationState == UISceneActivationStateForegroundActive) {
                return ws;
            }
            if (!statusBarScene) {
                statusBarScene = ws;
            }
        }
        if (!activeFallback && ws.activationState == UISceneActivationStateForegroundActive) {
            activeFallback = ws;
        }
        if (!anyFallback) {
            anyFallback = ws;
        }
    }
    return statusBarScene ?: (activeFallback ?: anyFallback);
}

- (void)armMinuteTimer {
    [self.minuteTimer invalidate];
    self.minuteTimer = nil;

    NSTimeInterval now = [[NSDate date] timeIntervalSinceReferenceDate];
    NSTimeInterval rem = 60.0 - fmod(now, 60.0);
    if (rem < 0.1 || rem > 60.0) {
        rem = 60.0;
    }
    __weak typeof(self) weakSelf = self;
    self.minuteTimer = [NSTimer scheduledTimerWithTimeInterval:rem + 0.05
                                                       repeats:NO
                                                         block:^(__unused NSTimer *t) {
                                                             __strong typeof(weakSelf) strongSelf = weakSelf;
                                                             if (!strongSelf) {
                                                                 return;
                                                             }
                                                             [strongSelf installOrUpdate];
                                                             [strongSelf armMinuteTimer];
                                                         }];
}

- (void)scheduleRefresh {
    if (g_role != S25U_ROLE_SPRINGBOARD || self.refreshPending) {
        return;
    }
    self.refreshPending = YES;
    dispatch_async(dispatch_get_main_queue(), ^{
        self.refreshPending = NO;
        [self installOrUpdate];
    });
}

- (void)ensureWindowForScene:(UIWindowScene *)scene bounds:(CGRect)bounds {
    if (!self.window) {
        UIWindow *win = nil;
        if (scene) {
            win = [[UIWindow alloc] initWithWindowScene:scene];
            win.frame = bounds;
        } else {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
            win = [[UIWindow alloc] initWithFrame:bounds];
#pragma clang diagnostic pop
        }
        win.userInteractionEnabled = NO;
        win.opaque = NO;
        win.backgroundColor = [UIColor clearColor];
        win.windowLevel = UIWindowLevelStatusBar + 50.0;
        win.clipsToBounds = NO;
        win.hidden = YES;

        UIViewController *root = [[OneiOSS25URootViewController alloc] init];
        root.view.opaque = NO;
        root.view.backgroundColor = [UIColor clearColor];
        root.view.userInteractionEnabled = NO;
        win.rootViewController = root;

        UIImageView *pill = [[UIImageView alloc] initWithFrame:CGRectZero];
        pill.opaque = NO;
        pill.layer.opaque = NO;
        pill.layer.contentsFormat = kCAContentsFormatRGBA8Uint;
        pill.backgroundColor = [UIColor clearColor];
        pill.contentMode = UIViewContentModeScaleToFill;
        pill.userInteractionEnabled = NO;
        pill.hidden = YES;
        [root.view addSubview:pill];

        UILabel *clockLbl = [[UILabel alloc] initWithFrame:CGRectZero];
        clockLbl.userInteractionEnabled = NO;
        clockLbl.font = [UIFont monospacedDigitSystemFontOfSize:16.0 weight:UIFontWeightSemibold];
        clockLbl.textAlignment = NSTextAlignmentCenter;
        clockLbl.adjustsFontSizeToFitWidth = YES;
        clockLbl.minimumScaleFactor = 0.8;
        clockLbl.hidden = YES;
        [root.view addSubview:clockLbl];

        self.window = win;
        self.pillView = pill;
        self.leftClockLabel = clockLbl;
    } else if (scene && self.window.windowScene != scene) {
        self.window.windowScene = scene;
    }
}

- (void)installOrUpdate {
    typedef struct {
        BOOL initialized;
        BOOL isLandscape;
        BOOL showPill;
        BOOL showClock;
        BOOL nativeAperture;
        BOOL nativeClock;
        BOOL coverSheet;
        double jindoDy;
    } s25u_overlay_log_state_t;
    static s25u_overlay_log_state_t s_last_log_state = {0};

    UIWindowScene *scene = [self activeMainWindowScene];
    CGRect bounds = scene ? scene.effectiveGeometry.coordinateSpace.bounds : CGRectZero;
    double scale = scene && scene.screen ? scene.screen.scale : 0.0;
    if (CGRectIsEmpty(bounds) && scene && scene.screen) {
        bounds = scene.screen.bounds;
    }
    if (CGRectIsEmpty(bounds) || scale <= 0.0) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        UIScreen *mainScreen = [UIScreen mainScreen];
        bounds = mainScreen.bounds;
        scale = mainScreen.scale;
#pragma clang diagnostic pop
    }

    UIInterfaceOrientation effectiveOrient =
        scene ? scene.effectiveGeometry.interfaceOrientation : UIInterfaceOrientationUnknown;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    UIInterfaceOrientation sceneOrient = scene ? scene.interfaceOrientation : UIInterfaceOrientationUnknown;
#pragma clang diagnostic pop
    UIApplication *app = [UIApplication sharedApplication];
    UIInterfaceOrientation appActiveOrient = safe_objc_interface_orientation(app, "activeInterfaceOrientation");
    NSSet<UIScene *> *allScenes = app ? app.connectedScenes : nil;

    BOOL foregroundLandscape =
        UIInterfaceOrientationIsLandscape(effectiveOrient) ||
        UIInterfaceOrientationIsLandscape(sceneOrient) ||
        UIInterfaceOrientationIsLandscape(appActiveOrient) ||
        (bounds.size.width > bounds.size.height);
    if (!foregroundLandscape) {
        for (UIScene *s in allScenes) {
            if (![s isKindOfClass:[UIWindowScene class]] || is_system_aperture_scene(s)) {
                continue;
            }
            if (s.activationState != UISceneActivationStateForegroundActive &&
                s.activationState != UISceneActivationStateForegroundInactive) {
                continue;
            }
            UIWindowScene *ws = (UIWindowScene *)s;
            UIInterfaceOrientation wsEff = ws.effectiveGeometry.interfaceOrientation;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
            UIInterfaceOrientation wsOrient = ws.interfaceOrientation;
#pragma clang diagnostic pop
            CGRect wsBounds = ws.effectiveGeometry.coordinateSpace.bounds;
            if (UIInterfaceOrientationIsLandscape(wsEff) ||
                UIInterfaceOrientationIsLandscape(wsOrient) ||
                (!CGRectIsEmpty(wsBounds) && wsBounds.size.width > wsBounds.size.height &&
                 wsBounds.size.height >= 300.0)) {
                foregroundLandscape = YES;
                break;
            }
            for (UIWindow *w in ws.windows) {
                if ((self.window && w == self.window) || w.hidden || w.alpha < 0.05 ||
                    is_system_aperture_window(w)) {
                    continue;
                }
                CGRect wb = w.bounds;
                if (wb.size.width > wb.size.height && wb.size.height >= 300.0) {
                    foregroundLandscape = YES;
                    break;
                }
                UIInterfaceOrientation wo = safe_objc_interface_orientation(w, "interfaceOrientation");
                if (wo == UIInterfaceOrientationUnknown) {
                    wo = safe_objc_interface_orientation(w, "_windowInterfaceOrientation");
                }
                if (UIInterfaceOrientationIsLandscape(wo)) {
                    foregroundLandscape = YES;
                    break;
                }
            }
            if (foregroundLandscape) {
                break;
            }
        }
    }

    if (foregroundLandscape) {
        apply_aperture_windows_state(0.0, YES, bounds, NULL, NULL, NULL);
        self.pillView.hidden = YES;
        self.leftClockLabel.hidden = YES;
        self.window.hidden = YES;
        if (!s_last_log_state.initialized || !s_last_log_state.isLandscape) {
            s_last_log_state.initialized = YES;
            s_last_log_state.isLandscape = YES;
            s_last_log_state.showPill = NO;
            s_last_log_state.showClock = NO;
            s_last_log_state.nativeAperture = NO;
            s_last_log_state.nativeClock = NO;
            s_last_log_state.coverSheet = NO;
            s_last_log_state.jindoDy = 0.0;
            os_log(OS_LOG_DEFAULT,
                   "oneios-s25u-ui: hidden in landscape bounds=%.0fx%.0f@%.0fx orient=%ld/%ld app=%ld",
                   bounds.size.width, bounds.size.height, scale,
                   (long)effectiveOrient, (long)sceneOrient, (long)appActiveOrient);
        }
        return;
    }

    s25u_ui_layout_t layout =
        s25u_ui_compute_layout(bounds.size.width, bounds.size.height, scale, g_bootargs);
    if (!layout.valid || !layout.show_island) {
        apply_aperture_windows_state(0.0, (bounds.size.width > bounds.size.height), bounds, NULL, NULL, NULL);
        self.pillView.hidden = YES;
        self.leftClockLabel.hidden = YES;
        self.window.hidden = YES;
        return;
    }

    BOOL nativeClockFound = NO;
    BOOL sawStatusBarWindow = NO;
    BOOL visibleStatusBarWindow = NO;
    BOOL nativeApertureActive = NO;
    BOOL coverSheetVisible = NO;
    CGFloat apertureLevel = 0.0;
    CGFloat apertureMaxWidth = 0.0;
    double leftEarOccupiedMaxX = 0.0;
    UIColor *sampledInk = nil;

    apply_aperture_windows_state(layout.jindo_dy, NO, bounds,
                                 &nativeApertureActive, &apertureLevel, &apertureMaxWidth);

    for (UIScene *s in allScenes) {
        if (![s isKindOfClass:[UIWindowScene class]]) {
            continue;
        }
        UIWindowScene *ws = (UIWindowScene *)s;
        for (UIWindow *w in ws.windows) {
            if (self.window && w == self.window) {
                continue;
            }
            NSString *clsName = NSStringFromClass([w class]);
            if ([clsName containsString:@"StatusBarWindow"]) {
                sawStatusBarWindow = YES;
                if (!w.hidden && w.alpha >= 0.05) {
                    visibleStatusBarWindow = YES;
                    NSUInteger budget = 1024;
                    inspect_status_bar_tree(w, w, layout.island_pill.x, &nativeClockFound,
                                            &leftEarOccupiedMaxX, &sampledInk, &budget);
                }
            }
            if ([clsName containsString:@"SystemAperture"]) {
                if (!w.hidden && w.alpha >= 0.05) {
                    NSUInteger budget = 256;
                    CGFloat winMaxW = 0.0;
                    if (window_has_visible_aperture_pill(w, &budget, &winMaxW)) {
                        nativeApertureActive = YES;
                        if (w.windowLevel > apertureLevel) {
                            apertureLevel = w.windowLevel;
                        }
                        if (winMaxW > apertureMaxWidth) {
                            apertureMaxWidth = winMaxW;
                        }
                    }
                }
            }
            if ([clsName containsString:@"CoverSheet"] || [clsName containsString:@"LockScreen"]) {
                if (!w.hidden && w.alpha >= 0.05) {
                    coverSheetVisible = YES;
                }
            }
        }
    }

    BOOL statusBarHidden = (sawStatusBarWindow && !visibleStatusBarWindow);
    BOOL expandedAperture = (apertureMaxWidth > layout.island_pill.w + 20.0);
    bool clockFallbackEnabled = s25u_ui_clock_fallback_enabled(g_bootargs);
    bool showPill = false;
    bool showClock = false;
    s25u_ui_overlay_visibility(layout.show_island,
                               nativeApertureActive ? true : false,
                               nativeClockFound ? true : false,
                               statusBarHidden ? true : false,
                               coverSheetVisible ? true : false,
                               clockFallbackEnabled,
                               &showPill,
                               &showClock);

    s25u_rect_t clockRect = {0};
    if (showClock &&
        (expandedAperture || !s25u_ui_fallback_clock_rect(&layout, leftEarOccupiedMaxX, &clockRect))) {
        showClock = false;
    }

    if (!showPill && !showClock) {
        self.pillView.hidden = YES;
        self.leftClockLabel.hidden = YES;
        self.window.hidden = YES;
    } else {
        [self ensureWindowForScene:scene bounds:bounds];
        self.window.frame = bounds;

        // Sit cleanly below native SystemAperture (so Live Activities render on top) while keeping
        // the physical camera punch hole masked; otherwise sit above status bar/app chrome.
        if (nativeApertureActive && apertureLevel > UIWindowLevelStatusBar + 1.0) {
            self.window.windowLevel = apertureLevel - 0.5;
        } else {
            self.window.windowLevel = UIWindowLevelStatusBar + 50.0;
        }

        if (showPill) {
            double pillW = layout.island_pill.w;
            double pillH = layout.island_pill.h;
            double renderScale = scale > 0.0 ? scale : 3.0;
            if (!self.pillView.image ||
                fabs(self.pillImageW - pillW) > 1e-4 ||
                fabs(self.pillImageH - pillH) > 1e-4 ||
                fabs(self.pillImageScale - renderScale) > 1e-4) {
                UIImage *pillImg = create_island_pill_image(pillW, pillH, renderScale);
                if (pillImg) {
                    self.pillView.image = pillImg;
                    self.pillView.opaque = NO;
                    self.pillView.layer.opaque = NO;
                    self.pillView.layer.contentsFormat = kCAContentsFormatRGBA8Uint;
                    self.pillImageW = pillW;
                    self.pillImageH = pillH;
                    self.pillImageScale = renderScale;
                }
            }
            self.pillView.frame = CGRectMake(layout.island_pill.x, layout.island_pill.y, pillW, pillH);
            self.pillView.hidden = NO;
        } else {
            self.pillView.hidden = YES;
        }

        if (showClock) {
            NSString *rawTime = [self.timeFormatter stringFromDate:[NSDate date]];
            char cleanTime[64] = {0};
            if (rawTime) {
                s25u_ui_strip_ampm([rawTime UTF8String], cleanTime, sizeof(cleanTime));
            }
            NSString *timeStr = (cleanTime[0] != '\0')
                ? [NSString stringWithUTF8String:cleanTime]
                : rawTime;
            self.leftClockLabel.text = timeStr;
            if (sampledInk) {
                self.leftClockLabel.textColor = sampledInk;
            } else {
                UIUserInterfaceStyle style = self.window.traitCollection.userInterfaceStyle;
                self.leftClockLabel.textColor = (style == UIUserInterfaceStyleLight)
                    ? [UIColor blackColor]
                    : [UIColor whiteColor];
            }
            self.leftClockLabel.textAlignment =
                (leftEarOccupiedMaxX > 0.0) ? NSTextAlignmentRight : NSTextAlignmentCenter;
            self.leftClockLabel.frame = CGRectMake(clockRect.x, clockRect.y, clockRect.w, clockRect.h);
            self.leftClockLabel.hidden = NO;
        } else {
            self.leftClockLabel.hidden = YES;
        }

        self.window.hidden = NO;
    }

    BOOL bShowPill = showPill ? YES : NO;
    BOOL bShowClock = showClock ? YES : NO;
    if (!s_last_log_state.initialized ||
        s_last_log_state.isLandscape ||
        s_last_log_state.showPill != bShowPill ||
        s_last_log_state.showClock != bShowClock ||
        s_last_log_state.nativeAperture != nativeApertureActive ||
        s_last_log_state.nativeClock != nativeClockFound ||
        s_last_log_state.coverSheet != coverSheetVisible ||
        fabs(s_last_log_state.jindoDy - layout.jindo_dy) > 1e-4) {
        s_last_log_state.initialized = YES;
        s_last_log_state.isLandscape = NO;
        s_last_log_state.showPill = bShowPill;
        s_last_log_state.showClock = bShowClock;
        s_last_log_state.nativeAperture = nativeApertureActive;
        s_last_log_state.nativeClock = nativeClockFound;
        s_last_log_state.coverSheet = coverSheetVisible;
        s_last_log_state.jindoDy = layout.jindo_dy;
        os_log(OS_LOG_DEFAULT,
               "oneios-s25u-ui: bounds=%.0fx%.0f@%.0fx showPill=%d showClock=%d nativeAperture=%d nativeTime=%d coverSheet=%d statusHidden=%d jindoDy=%.1f pill=(%.1f,%.1f %.1fx%.1f) safeTop=%.1f corner=%.1f",
               bounds.size.width, bounds.size.height, scale,
               showPill ? 1 : 0, showClock ? 1 : 0,
               nativeApertureActive ? 1 : 0, nativeClockFound ? 1 : 0,
               coverSheetVisible ? 1 : 0, statusBarHidden ? 1 : 0,
               layout.jindo_dy,
               layout.island_pill.x, layout.island_pill.y,
               layout.island_pill.w, layout.island_pill.h,
               layout.safe_area.top, layout.corner_radius);
    }
}

@end

__attribute__((constructor)) static void oneios_s25u_ui_init(void) {
    const char *prog = getprogname();
    g_role = s25u_ui_process_role(prog);
    if (g_role == S25U_ROLE_NONE) {
        return;
    }

    size_t sz = sizeof(g_bootargs) - 1;
    if (sysctlbyname("kern.bootargs", g_bootargs, &sz, NULL, 0) != 0) {
        g_bootargs[0] = '\0';
        sz = 0;
    }
    g_bootargs[sz] = '\0';

    bool dt_flag = read_xnuhost_dt_u32_flag("s25u-ui");
    const char *env_flag = getenv("ONEIOS_S25U_UI");
    const char *dyld_insert = getenv("DYLD_INSERT_LIBRARIES");
    if (!s25u_ui_should_activate(g_bootargs, dt_flag, env_flag, dyld_insert)) {
        return;
    }

    install_uikit_hooks_once();
    os_log(OS_LOG_DEFAULT, "oneios-s25u-ui: hooked in %s (role=%d dt=%d)",
           prog ? prog : "?", (int)g_role, dt_flag ? 1 : 0);

    if (g_role == S25U_ROLE_SPRINGBOARD) {
        NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
        NSOperationQueue *mq = [NSOperationQueue mainQueue];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        NSArray<NSNotificationName> *names = @[
            UIApplicationDidFinishLaunchingNotification,
            UIApplicationDidBecomeActiveNotification,
            UIApplicationSignificantTimeChangeNotification,
            UIApplicationWillChangeStatusBarOrientationNotification,
            UIApplicationDidChangeStatusBarOrientationNotification,
            UISceneDidActivateNotification,
            UISceneWillEnterForegroundNotification,
            UIWindowDidBecomeVisibleNotification,
            UIWindowDidBecomeHiddenNotification,
            UIDeviceOrientationDidChangeNotification,
            NSSystemClockDidChangeNotification,
        ];
#pragma clang diagnostic pop
        for (NSNotificationName name in names) {
            [nc addObserverForName:name
                            object:nil
                             queue:mq
                        usingBlock:^(__unused NSNotification *note) {
                            OneiOSS25UIslandOverlay *overlay = [OneiOSS25UIslandOverlay sharedOverlay];
                            [overlay scheduleRefresh];
                            if (!overlay.minuteTimer) {
                                [overlay armMinuteTimer];
                            }
                        }];
        }
    }
}
