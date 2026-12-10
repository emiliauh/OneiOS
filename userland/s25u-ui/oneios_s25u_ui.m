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
#include <os/lock.h>
#include <os/log.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>

#include "s25u_ui_geometry.h"

static char g_bootargs[2048];
static s25u_process_role_t g_role = S25U_ROLE_NONE;
static BOOL g_enabled = NO;
static BOOL g_hooks_installed = NO;

typedef UIEdgeInsets (*SafeAreaIMP)(id, SEL);
typedef CGFloat (*CornerRadiusIMP)(id, SEL);
typedef double (*ScreenDoubleIMP)(id, SEL);
typedef void (*SetTransformIMP)(id, SEL, CGAffineTransform);
typedef void (*SetAlphaIMP)(id, SEL, CGFloat);
typedef void (*LayoutSubviewsIMP)(id, SEL);

static SafeAreaIMP g_orig_window_safe_area = NULL;
static SafeAreaIMP g_orig_kbd_dock_safe_area = NULL;
static LayoutSubviewsIMP g_orig_kbd_dock_layout_subviews = NULL;
static BOOL g_kbd_dock_hooks_installed = NO;
static CornerRadiusIMP g_orig_screen_corner_radius = NULL;
static ScreenDoubleIMP g_orig_screen_native_points_per_mm = NULL;
static ScreenDoubleIMP g_orig_screen_points_per_inch = NULL;
static SetTransformIMP g_orig_aperture_set_transform = NULL;
static SetAlphaIMP g_orig_aperture_set_alpha = NULL;
static LayoutSubviewsIMP g_orig_aperture_layout_subviews = NULL;
static Class g_hooked_aperture_class = Nil;
static SetTransformIMP g_orig_statusbar_set_transform = NULL;
static LayoutSubviewsIMP g_orig_statusbar_layout_subviews = NULL;
static Class g_hooked_statusbar_class = Nil;
static bool g_island_enabled = true;
static double g_aperture_portrait_dy = 0.0;
static s25u_aperture_transform_t g_aperture_transform = {1.0, 1.0, 0.0, false};
static double g_statusbar_portrait_dy = 0.0;
static BOOL g_aperture_landscape = NO;
static BOOL g_aperture_expanded = NO;
static CGFloat g_desired_aperture_alpha = 1.0;
static BOOL g_applying_aperture_transform = NO;
static BOOL g_applying_aperture_alpha = NO;
static BOOL g_in_aperture_layout_subviews = NO;
static BOOL g_applying_statusbar_transform = NO;
static BOOL g_in_statusbar_layout_subviews = NO;
static BOOL g_in_dock_layout_subviews = NO;

static const char kOneiOSLastRoundedRectKey = 0;
static const char kOneiOSLastRoundedPathKey = 0;
static const char kOneiOSHidApertureKey = 0;
static const char kOneiOSHidKeyLineKey = 0;

static UIInterfaceOrientation safe_objc_interface_orientation(id obj, const char *sel_name);
static BOOL detect_foreground_landscape(UIWindowScene *scene, CGRect bounds, UIWindow *overlayWin);
static BOOL is_system_aperture_window(UIWindow *w);
static BOOL is_system_aperture_curtain_window(UIWindow *w);
static BOOL aperture_is_animating(UIWindow *win);
static void install_aperture_subview_hooks_once(void);
static void install_statusbar_window_hooks_once(Class candidate);
static void install_displaylink_120hz_hooks_once(void);
static void apply_statusbar_window_transform_if_needed(UIWindow *win,
                                                       BOOL isLandscape,
                                                       const s25u_ui_layout_t *portraitLayout);
static void scan_system_aperture_window(UIWindow *win,
                                        CGRect screenBounds,
                                        BOOL isCurtain,
                                        BOOL applyRounding,
                                        BOOL ignoreRootAlpha,
                                        BOOL *foundPillOut,
                                        BOOL *expandedOut,
                                        BOOL *foundTargetPillOut,
                                        double *targetPillWOut,
                                        double *targetPillYOut,
                                        double *targetPillHOut);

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
@property(nonatomic, assign) BOOL settledRefreshPending;
+ (instancetype)sharedOverlay;
- (UIWindowScene *)activeMainWindowScene;
- (void)scheduleRefresh;
- (void)scheduleSettledRefresh;
- (void)installOrUpdate;
@end

// Read a 4-byte LE u32 (or CFNumber) DT property at `<dt_path>/<prop_name>` without
// adding a hard IOKit framework link dep. Returns false when absent or zero.
static bool read_dt_u32_nonzero(const char *dt_path, const char *prop_name) {
    if (!dt_path || !prop_name) {
        return false;
    }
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
    uint32_t entry = entry_from_path(main_port, dt_path);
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
                int64_t v = 0;
                if (CFNumberGetValue((CFNumberRef)val, kCFNumberSInt64Type, &v)) {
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

static s25u_ui_layout_t cached_compute_layout(double w, double h, double scale) {
    typedef struct {
        bool occupied;
        double w;
        double h;
        double scale;
        s25u_ui_layout_t layout;
    } s25u_layout_cache_entry_t;
    static os_unfair_lock s_cache_lock = OS_UNFAIR_LOCK_INIT;
    static s25u_layout_cache_entry_t s_entries[2] = {{0}};
    static size_t s_next_slot = 0;

    if (isfinite(w) && isfinite(h) && isfinite(scale) && w > 0.0 && h > 0.0 && scale > 0.0) {
        os_unfair_lock_lock(&s_cache_lock);
        for (size_t i = 0; i < 2; i++) {
            if (s_entries[i].occupied &&
                fabs(s_entries[i].w - w) < 1e-4 &&
                fabs(s_entries[i].h - h) < 1e-4 &&
                fabs(s_entries[i].scale - scale) < 1e-4) {
                s25u_ui_layout_t hit = s_entries[i].layout;
                os_unfair_lock_unlock(&s_cache_lock);
                return hit;
            }
        }
        os_unfair_lock_unlock(&s_cache_lock);
    }

    s25u_ui_layout_t computed = s25u_ui_compute_layout(w, h, scale, g_bootargs);

    if (isfinite(w) && isfinite(h) && isfinite(scale) && w > 0.0 && h > 0.0 && scale > 0.0) {
        os_unfair_lock_lock(&s_cache_lock);
        size_t slot = s_next_slot;
        s_next_slot = (s_next_slot + 1) & 1;
        s_entries[slot].occupied = true;
        s_entries[slot].w = w;
        s_entries[slot].h = h;
        s_entries[slot].scale = scale;
        s_entries[slot].layout = computed;
        os_unfair_lock_unlock(&s_cache_lock);
    }
    return computed;
}

static s25u_ui_layout_t current_screen_layout(UIScreen *screen) {
    if (!screen) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        screen = [UIScreen mainScreen];
#pragma clang diagnostic pop
    }
    if (!screen) {
        return cached_compute_layout(0.0, 0.0, 0.0);
    }
    CGRect bounds = screen.bounds;
    return cached_compute_layout(bounds.size.width, bounds.size.height, screen.scale);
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

    // Apply to full-screen root/app windows (and full-width keyboard windows in InputUI /
    // UIRemoteKeyboardWindow) so popovers/modals/sheets keep their own margins.
    CGRect wf = win.frame;
    NSString *winCls = NSStringFromClass([win class]);
    BOOL isKbdRoleOrWin = (g_role == S25U_ROLE_INPUTUI) ||
                          (winCls && [winCls containsString:@"UIRemoteKeyboardWindow"]);
    BOOL sameOrient = fabs(wf.size.width - layout.screen_w) <= 2.0 &&
                      fabs(wf.size.height - layout.screen_h) <= 2.0;
    BOOL swappedOrient = fabs(wf.size.width - layout.screen_h) <= 2.0 &&
                         fabs(wf.size.height - layout.screen_w) <= 2.0;
    BOOL isFullWidthKbd = isKbdRoleOrWin && wf.size.height >= 120.0 &&
                          (fabs(wf.size.width - layout.screen_w) <= 2.0 ||
                           fabs(wf.size.width - layout.screen_h) <= 2.0);
    if (!sameOrient && !swappedOrient && !isFullWidthKbd) {
        return orig;
    }
    BOOL needSwappedLayout = swappedOrient ||
        (isFullWidthKbd && !sameOrient && fabs(wf.size.width - layout.screen_h) <= 2.0);
    if (needSwappedLayout) {
        double screenScale = (screen && screen.scale > 0.0) ? screen.scale : 3.0;
        s25u_ui_layout_t winLayout = cached_compute_layout(
            layout.screen_h, layout.screen_w, screenScale);
        if (!winLayout.valid) {
            return orig;
        }
        layout = winLayout;
    }

    UIEdgeInsets adjusted = orig;
    if (layout.show_island) {
        if (adjusted.top > 0.0 && adjusted.top < layout.safe_area.top) {
            adjusted.top = layout.safe_area.top;
        }
        if (isKbdRoleOrWin) {
            if (adjusted.bottom < layout.safe_area.bottom) {
                adjusted.bottom = layout.safe_area.bottom;
            }
        } else if (adjusted.bottom > 0.0 && adjusted.bottom < layout.safe_area.bottom) {
            adjusted.bottom = layout.safe_area.bottom;
        }
    } else {
        // Landscape: keep horizontal edges clear of bezel camera cutout when present.
        // Keyboard windows in InputUI/UIRemoteKeyboardWindow receive unconditional safe insets
        // (even from 0.0) so bottom-left Emoji/Globe and bottom-right Dictation clear the corners.
        if (isKbdRoleOrWin) {
            if (adjusted.left < layout.safe_area.left) {
                adjusted.left = layout.safe_area.left;
            }
            if (adjusted.right < layout.safe_area.right) {
                adjusted.right = layout.safe_area.right;
            }
            if (adjusted.bottom < layout.safe_area.bottom) {
                adjusted.bottom = layout.safe_area.bottom;
            }
        } else {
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
    }
    return adjusted;
}

static s25u_ui_layout_t resolve_view_layout(UIView *view) {
    UIWindow *win = view ? view.window : nil;
    UIScreen *screen = (win && win.windowScene) ? win.windowScene.screen : nil;
    s25u_ui_layout_t layout = current_screen_layout(screen);
    if (!layout.valid) {
        return layout;
    }
    double screenScale = (screen && screen.scale > 0.0) ? screen.scale : layout.scale;
    // Require width > 520 pt before inferring landscape from window bounds so a portrait
    // hosted keyboard window (e.g. 440x330) is never misclassified as landscape.
    if (win && win.bounds.size.width > 520.0 &&
        win.bounds.size.width > win.bounds.size.height && layout.show_island) {
        s25u_ui_layout_t land = cached_compute_layout(
            layout.screen_h, layout.screen_w, screenScale);
        if (land.valid) {
            return land;
        }
    } else if (view && view.bounds.size.width > 520.0 && layout.show_island) {
        s25u_ui_layout_t land = cached_compute_layout(
            layout.screen_h, layout.screen_w, screenScale);
        if (land.valid) {
            return land;
        }
    }
    return layout;
}

static s25u_edge_insets_t dock_effective_insets(UIView *dockView, const s25u_ui_layout_t *layout) {
    s25u_edge_insets_t eff = s25u_ui_dock_insets(layout);
    if (!dockView || !layout || !layout->valid) {
        return eff;
    }
    UIWindow *win = dockView.window;
    if (!win || CGRectIsEmpty(win.bounds)) {
        return eff;
    }
    CGRect inWin = [dockView convertRect:dockView.bounds toView:win];
    double distLeft = (double)inWin.origin.x;
    double distRight = (double)win.bounds.size.width - (double)CGRectGetMaxX(inWin);
    double distBottom = (double)win.bounds.size.height - (double)CGRectGetMaxY(inWin);
    eff.left = fmax(0.0, eff.left - distLeft);
    eff.right = fmax(0.0, eff.right - distRight);
    eff.bottom = fmax(0.0, eff.bottom - distBottom);
    return eff;
}

static UIEdgeInsets hook_kbd_dock_safe_area(id self_obj, SEL _cmd) {
    UIEdgeInsets orig = g_orig_kbd_dock_safe_area ? g_orig_kbd_dock_safe_area(self_obj, _cmd) : UIEdgeInsetsZero;
    if (!s25u_ui_role_hosts_keyboard_dock(g_role) || ![self_obj isKindOfClass:[UIView class]]) {
        return orig;
    }
    UIView *dockView = (UIView *)self_obj;
    s25u_ui_layout_t layout = resolve_view_layout(dockView);
    if (!layout.valid) {
        return orig;
    }
    s25u_edge_insets_t eff = dock_effective_insets(dockView, &layout);
    UIEdgeInsets adjusted = orig;
    if (adjusted.left < eff.left) {
        adjusted.left = eff.left;
    }
    if (adjusted.right < eff.right) {
        adjusted.right = eff.right;
    }
    if (adjusted.bottom < eff.bottom) {
        adjusted.bottom = eff.bottom;
    }
    return adjusted;
}

static void clamp_dock_item_view(UIView *sub,
                                 UIView *container,
                                 s25u_edge_insets_t eff,
                                 BOOL isPortrait,
                                 CGRect winBounds) {
    if (!sub || sub.hidden || sub.alpha < 0.01) {
        return;
    }
    CGRect bounds = container.bounds;
    CGRect f = sub.frame;
    NSString *clsName = NSStringFromClass([sub class]);
    if (clsName && [clsName containsString:@"ModeSwitcher"]) {
        return;
    }
    BOOL isDockItem = clsName && ([clsName containsString:@"DockItem"] || [clsName containsString:@"Button"]);
    BOOL isSmallItem = f.size.width > 0.0 && f.size.width <= fmin(120.0, bounds.size.width * 0.35) &&
                       f.size.height > 0.0 && f.size.height <= 96.0;
    if (!isDockItem && !isSmallItem) {
        return;
    }
    if (f.size.width <= 0.0 || f.size.height <= 0.0 || f.size.width >= bounds.size.width * 0.5) {
        return;
    }

    s25u_rect_t glyph = {0.0, 0.0, 0.0, 0.0};
    for (UIView *child in sub.subviews) {
        if (child.hidden || child.alpha < 0.01) {
            continue;
        }
        NSString *childCls = NSStringFromClass([child class]);
        BOOL isGlyphView = [child isKindOfClass:[UIImageView class]] ||
                           (childCls && [childCls containsString:@"SlotView"]);
        if (!isGlyphView) {
            continue;
        }
        CGRect cf = child.frame;
        if (cf.size.width <= 0.0 || cf.size.width > 64.0 ||
            cf.size.height <= 0.0 || cf.size.height > 64.0) {
            continue;
        }
        glyph.x = (double)cf.origin.x;
        glyph.y = (double)cf.origin.y;
        glyph.w = (double)cf.size.width;
        glyph.h = (double)cf.size.height;
        break;
    }

    s25u_rect_t item = { f.origin.x, f.origin.y, f.size.width, f.size.height };
    s25u_rect_t clamped = s25u_ui_adjust_dock_item_for_glyph(
        item, glyph, bounds.size.width, bounds.size.height, eff);

    BOOL changed = fabs(clamped.x - f.origin.x) > 0.25 ||
                   fabs(clamped.y - f.origin.y) > 0.25;
    if (changed) {
        sub.frame = CGRectMake(clamped.x, clamped.y, clamped.w, clamped.h);
    }

    static BOOL s_logged_port_clamped = NO;
    static BOOL s_logged_port_seen = NO;
    static BOOL s_logged_land_clamped = NO;
    static BOOL s_logged_land_seen = NO;
    BOOL *loggedClamped = isPortrait ? &s_logged_port_clamped : &s_logged_land_clamped;
    BOOL *loggedSeen = isPortrait ? &s_logged_port_seen : &s_logged_land_seen;
    BOOL shouldLog = changed ? !*loggedClamped : (!*loggedClamped && !*loggedSeen);
    if (shouldLog) {
        if (changed) {
            *loggedClamped = YES;
        }
        *loggedSeen = YES;
        os_log(OS_LOG_DEFAULT,
               "oneios-s25u-ui: kbd-dock dock=UIKeyboardDockView port=%d clamped=%d cls=%{public}@ item=(%.1f,%.1f %.1fx%.1f)->(%.1f,%.1f) container=%.0fx%.0f win=%.0fx%.0f safe=(L%.1f,R%.1f,B%.1f)",
               isPortrait ? 1 : 0,
               changed ? 1 : 0,
               clsName ?: @"?",
               (double)f.origin.x, (double)f.origin.y,
               (double)f.size.width, (double)f.size.height,
               clamped.x, clamped.y,
               (double)bounds.size.width, (double)bounds.size.height,
               (double)winBounds.size.width, (double)winBounds.size.height,
               eff.left, eff.right, eff.bottom);
    }
}

static void hook_kbd_dock_layout_subviews(id self_obj, SEL _cmd) {
    if (g_orig_kbd_dock_layout_subviews) {
        g_orig_kbd_dock_layout_subviews(self_obj, _cmd);
    }
    if (!s25u_ui_role_hosts_keyboard_dock(g_role) || g_in_dock_layout_subviews ||
        ![self_obj isKindOfClass:[UIView class]]) {
        return;
    }
    UIView *dockView = (UIView *)self_obj;
    s25u_ui_layout_t layout = resolve_view_layout(dockView);
    if (!layout.valid) {
        return;
    }
    CGRect bounds = dockView.bounds;
    if (bounds.size.width <= 0.0 || bounds.size.height <= 0.0) {
        return;
    }
    s25u_edge_insets_t eff = dock_effective_insets(dockView, &layout);
    CGRect winBounds = dockView.window ? dockView.window.bounds : CGRectZero;
    BOOL isPortrait = layout.show_island ? YES : NO;

    g_in_dock_layout_subviews = YES;
    for (UIView *sub in dockView.subviews) {
        if (sub.hidden || sub.alpha < 0.01) {
            continue;
        }
        CGRect f = sub.frame;
        if (f.size.width >= bounds.size.width * 0.5 &&
            ![sub isKindOfClass:[UIVisualEffectView class]] &&
            sub.subviews.count > 0) {
            s25u_edge_insets_t subEff = eff;
            subEff.left = fmax(0.0, eff.left - (double)f.origin.x);
            subEff.right = fmax(0.0, eff.right - ((double)bounds.size.width - (double)CGRectGetMaxX(f)));
            subEff.bottom = fmax(0.0, eff.bottom - ((double)bounds.size.height - (double)CGRectGetMaxY(f)));
            for (UIView *grand in sub.subviews) {
                clamp_dock_item_view(grand, sub, subEff, isPortrait, winBounds);
            }
            continue;
        }
        clamp_dock_item_view(sub, dockView, eff, isPortrait, winBounds);
    }
    g_in_dock_layout_subviews = NO;
}

static void install_kbd_dock_hooks_once(BOOL fromLazyNotification) {
    if (!s25u_ui_role_hosts_keyboard_dock(g_role) || g_kbd_dock_hooks_installed) {
        return;
    }
    Class dock_cls = objc_getClass("UIKeyboardDockView");
    if (!dock_cls || dock_cls == [UIView class] || ![dock_cls isSubclassOfClass:[UIView class]]) {
        return;
    }
    SEL sa_sel = @selector(safeAreaInsets);
    Method sa_m = class_getInstanceMethod(dock_cls, sa_sel);
    const char *sa_enc = sa_m ? method_getTypeEncoding(sa_m) : NULL;
    if (sa_m && sa_enc && strncmp(sa_enc, "{UIEdgeInsets", 13) == 0) {
        IMP sa_orig = method_getImplementation(sa_m);
        if (sa_orig && sa_orig != (IMP)hook_kbd_dock_safe_area) {
            g_orig_kbd_dock_safe_area = (SafeAreaIMP)sa_orig;
            if (!class_addMethod(dock_cls, sa_sel, (IMP)hook_kbd_dock_safe_area, sa_enc)) {
                method_setImplementation(sa_m, (IMP)hook_kbd_dock_safe_area);
            }
        }
    }
    BOOL layoutHooked = NO;
    SEL ls_sel = @selector(layoutSubviews);
    Method ls_m = class_getInstanceMethod(dock_cls, ls_sel);
    const char *ls_enc = ls_m ? method_getTypeEncoding(ls_m) : NULL;
    if (ls_m && ls_enc && ls_enc[0] == 'v') {
        IMP ls_orig = method_getImplementation(ls_m);
        if (ls_orig == (IMP)hook_kbd_dock_layout_subviews) {
            layoutHooked = YES;
        } else if (ls_orig) {
            g_orig_kbd_dock_layout_subviews = (LayoutSubviewsIMP)ls_orig;
            if (!class_addMethod(dock_cls, ls_sel, (IMP)hook_kbd_dock_layout_subviews, ls_enc)) {
                method_setImplementation(ls_m, (IMP)hook_kbd_dock_layout_subviews);
            }
            layoutHooked = YES;
        }
    }
    if (layoutHooked) {
        g_kbd_dock_hooks_installed = YES;
        if (fromLazyNotification) {
            os_log(OS_LOG_DEFAULT,
                   "oneios-s25u-ui: kbd-dock-hook installed lazily cls=UIKeyboardDockView role=%d",
                   (int)g_role);
        }
    }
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
    // Replace missing (0) or fallback WatchKit/ProMax corner radii (and QHD+ 19 pt when scaled to 440 pt).
    if (orig <= 1.0 || fabs(orig - 44.0) < 0.5 || fabs(orig - 62.0) < 0.5 ||
        (layout.corner_radius < 18.0 && fabs(orig - 19.0) < 0.5)) {
        return (CGFloat)layout.corner_radius;
    }
    return orig;
}

static double hook_screen_native_points_per_mm(id self_obj, SEL _cmd) {
    double orig = g_orig_screen_native_points_per_mm ? g_orig_screen_native_points_per_mm(self_obj, _cmd) : 0.0;
    if (!g_enabled || (isfinite(orig) && orig > 0.1) || ![self_obj isKindOfClass:[UIScreen class]]) {
        return orig;
    }
    static BOOL s_in_hook = NO;
    if (s_in_hook) {
        return orig;
    }
    s_in_hook = YES;
    s25u_ui_layout_t layout = current_screen_layout((UIScreen *)self_obj);
    s_in_hook = NO;
    if (!layout.valid || layout.native_points_per_mm <= 0.0) {
        return orig;
    }
    static BOOL s_logged_dpi = NO;
    if (!s_logged_dpi) {
        s_logged_dpi = YES;
        os_log(OS_LOG_DEFAULT,
               "oneios-s25u-ui: screen-dpi ppi=%.1f ppInch=%.2f nativePtPerMm=%.4f role=%d",
               layout.ppi,
               layout.points_per_inch,
               layout.native_points_per_mm,
               (int)g_role);
    }
    return layout.native_points_per_mm;
}

static double hook_screen_points_per_inch(id self_obj, SEL _cmd) {
    double orig = g_orig_screen_points_per_inch ? g_orig_screen_points_per_inch(self_obj, _cmd) : 0.0;
    if (!g_enabled || (isfinite(orig) && orig > 1.0) || ![self_obj isKindOfClass:[UIScreen class]]) {
        return orig;
    }
    static BOOL s_in_hook = NO;
    if (s_in_hook) {
        return orig;
    }
    s_in_hook = YES;
    s25u_ui_layout_t layout = current_screen_layout((UIScreen *)self_obj);
    s_in_hook = NO;
    if (!layout.valid || layout.points_per_inch <= 0.0) {
        return orig;
    }
    return layout.points_per_inch;
}

static BOOL is_identity_or_near(CGAffineTransform t) {
    return fabs(t.a - 1.0) < 1e-4 && fabs(t.b) < 1e-4 &&
           fabs(t.c) < 1e-4 && fabs(t.d - 1.0) < 1e-4 &&
           fabs(t.tx) < 1e-4 && fabs(t.ty) < 1e-4;
}

static BOOL is_axis_aligned_transform(CGAffineTransform t) {
    return fabs(t.b) < 1e-4 && fabs(t.c) < 1e-4;
}

static BOOL transform_matches(CGAffineTransform a, CGAffineTransform b) {
    return fabs(a.a - b.a) <= 0.002 && fabs(a.d - b.d) <= 0.002 &&
           fabs(a.b - b.b) < 1e-4 && fabs(a.c - b.c) < 1e-4 &&
           fabs(a.tx - b.tx) <= 0.05 && fabs(a.ty - b.ty) <= 0.05;
}

static s25u_aperture_transform_t fallback_aperture_transform(const s25u_ui_layout_t *portraitLayout, double winH) {
    if (!portraitLayout || !portraitLayout->valid || winH <= 0.0) {
        return (s25u_aperture_transform_t){1.0, 1.0, 0.0, false};
    }
    double shortPt = fmin(portraitLayout->screen_w, portraitLayout->screen_h);
    double nomY = (shortPt < 420.0) ? 11.0 : 14.0;
    double nomH = (shortPt < 420.0) ? 34.0 : 36.67;
    return s25u_ui_aperture_transform_for_pill(nomY, 125.3333, nomH, winH, portraitLayout, g_bootargs);
}

static CGAffineTransform desired_aperture_cg_transform(UIWindow *win, s25u_aperture_transform_t at) {
    if (!g_island_enabled || !win || g_aperture_landscape || g_aperture_expanded || !at.valid ||
        win.bounds.size.width > win.bounds.size.height) {
        return CGAffineTransformIdentity;
    }
    return CGAffineTransformMake(at.sx, 0.0, 0.0, at.sy, 0.0, at.ty);
}

static BOOL should_apply_aperture_portrait_transform(UIWindow *win) {
    if (!g_island_enabled || !win || g_aperture_landscape || g_aperture_expanded || !g_aperture_transform.valid) {
        return NO;
    }
    // Transform only while the window's coordinate space keeps the short edge (physical camera bezel) at y = 0.
    if (win.bounds.size.width > win.bounds.size.height) {
        return NO;
    }
    return fabs(g_aperture_transform.sx - 1.0) > 0.002 ||
           fabs(g_aperture_transform.sy - 1.0) > 0.002 ||
           fabs(g_aperture_transform.ty) > 0.05;
}

static void set_aperture_window_alpha(UIWindow *w, CGFloat targetAlpha, BOOL forcedHidden) {
    if (!w) {
        return;
    }
    objc_setAssociatedObject(w, &kOneiOSHidApertureKey,
                             forcedHidden ? @YES : nil,
                             OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    if (fabs(w.alpha - targetAlpha) > 0.01) {
        BOOL prev = g_applying_aperture_alpha;
        g_applying_aperture_alpha = YES;
        w.alpha = targetAlpha;
        g_applying_aperture_alpha = prev;
    }
}

static BOOL aperture_layer_tree_is_animating(CALayer *layer, NSUInteger depth, NSUInteger *budget) {
    if (!layer || !budget || *budget == 0 || depth > 4) {
        return NO;
    }
    (*budget)--;
    if (depth > 0 && layer.delegate && [layer.delegate isKindOfClass:[UIView class]]) {
        UIView *v = (UIView *)layer.delegate;
        if (v.layer == layer) {
            NSString *cls = NSStringFromClass([v class]);
            if (cls &&
                ([cls isEqualToString:@"SBSystemApertureContainerView"] ||
                 [cls isEqualToString:@"_SAUIProvidedViewContainerView"] ||
                 [cls containsString:@"SystemApertureContainer"] ||
                 [cls containsString:@"ProvidedViewContainer"]) &&
                layer.animationKeys.count > 0) {
                return YES;
            }
        }
    }
    if (depth >= 4 || *budget == 0) {
        return NO;
    }
    NSArray<CALayer *> *subs = [layer.sublayers copy];
    for (CALayer *sub in subs) {
        if (aperture_layer_tree_is_animating(sub, depth + 1, budget)) {
            return YES;
        }
        if (*budget == 0) {
            break;
        }
    }
    return NO;
}

static BOOL aperture_is_animating(UIWindow *win) {
    if (!win || !win.layer) {
        return NO;
    }
    if (win.layer.animationKeys.count > 0) {
        return YES;
    }
    NSUInteger budget = 64;
    return aperture_layer_tree_is_animating(win.layer, 0, &budget);
}

static BOOL is_provided_view_container_name(NSString *clsName) {
    return clsName &&
           ([clsName isEqualToString:@"_SAUIProvidedViewContainerView"] ||
            [clsName containsString:@"ProvidedViewContainer"]);
}

static BOOL is_in_active_animation_transaction(void) {
    if (![NSThread isMainThread]) {
        return YES;
    }
    if ([UIView areAnimationsEnabled] && [UIView inheritedAnimationDuration] > 0.0) {
        return YES;
    }
    if ([CATransaction valueForKey:kCATransactionAnimationTimingFunction] != nil) {
        return YES;
    }
    return NO;
}

static BOOL layer_or_window_is_animating(CALayer *layer, UIView *view) {
    if (layer && layer.animationKeys.count > 0) {
        return YES;
    }
    if (layer && layer.superlayer && layer.superlayer.animationKeys.count > 0) {
        return YES;
    }
    if (view && view.layer && view.layer != layer && view.layer.animationKeys.count > 0) {
        return YES;
    }
    if (view && view.window) {
        if (is_system_aperture_window(view.window)) {
            return aperture_is_animating(view.window);
        }
        if (view.window.layer && view.window.layer.animationKeys.count > 0) {
            return YES;
        }
    }
    return NO;
}

static void hook_aperture_set_transform(id self_obj, SEL _cmd, CGAffineTransform transform) {
    CGAffineTransform target = transform;
    if (!g_applying_aperture_transform &&
        g_hooked_aperture_class && [self_obj isKindOfClass:g_hooked_aperture_class] &&
        [self_obj isKindOfClass:[UIWindow class]]) {
        UIWindow *win = (UIWindow *)self_obj;
        if (g_aperture_expanded || is_in_active_animation_transaction() || aperture_is_animating(win)) {
            if (g_role == S25U_ROLE_SPRINGBOARD) {
                [[OneiOSS25UIslandOverlay sharedOverlay] scheduleSettledRefresh];
            }
        } else if (is_identity_or_near(transform) &&
                   should_apply_aperture_portrait_transform(win)) {
            target = CGAffineTransformMake(g_aperture_transform.sx, 0.0,
                                           0.0, g_aperture_transform.sy,
                                           0.0, g_aperture_transform.ty);
        }
    }
    if (g_orig_aperture_set_transform) {
        g_orig_aperture_set_transform(self_obj, _cmd, target);
    }
}

static void hook_aperture_set_alpha(id self_obj, SEL _cmd, CGFloat alpha) {
    CGFloat target = alpha;
    BOOL clampedToHidden = NO;
    if (!g_applying_aperture_alpha &&
        g_hooked_aperture_class && [self_obj isKindOfClass:g_hooked_aperture_class] &&
        [self_obj isKindOfClass:[UIWindow class]]) {
        if (!g_island_enabled && alpha > 0.01) {
            target = 0.0;
            clampedToHidden = YES;
        }
    }
    if (clampedToHidden && [self_obj isKindOfClass:[UIWindow class]]) {
        objc_setAssociatedObject(self_obj, &kOneiOSHidApertureKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    } else if (g_island_enabled && [self_obj isKindOfClass:[UIWindow class]]) {
        objc_setAssociatedObject(self_obj, &kOneiOSHidApertureKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    if (g_orig_aperture_set_alpha) {
        BOOL prev = g_applying_aperture_alpha;
        g_applying_aperture_alpha = YES;
        g_orig_aperture_set_alpha(self_obj, _cmd, target);
        g_applying_aperture_alpha = prev;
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
    if (win.hidden) {
        return;
    }
    g_in_aperture_layout_subviews = YES;

    if (!g_island_enabled) {
        g_desired_aperture_alpha = 0.0;
        g_aperture_expanded = NO;
        g_aperture_portrait_dy = 0.0;
        g_aperture_transform = (s25u_aperture_transform_t){1.0, 1.0, 0.0, true};
        set_aperture_window_alpha(win, 0.0, YES);
        if (is_in_active_animation_transaction() || aperture_is_animating(win)) {
            if (g_role == S25U_ROLE_SPRINGBOARD) {
                [[OneiOSS25UIslandOverlay sharedOverlay] scheduleSettledRefresh];
            }
        } else if (is_axis_aligned_transform(win.transform) &&
                   !transform_matches(win.transform, CGAffineTransformIdentity)) {
            g_applying_aperture_transform = YES;
            win.transform = CGAffineTransformIdentity;
            g_applying_aperture_transform = NO;
        }
        g_in_aperture_layout_subviews = NO;
        return;
    }

    UIScreen *screen = win.windowScene ? win.windowScene.screen : nil;
    if (!screen) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        screen = [UIScreen mainScreen];
#pragma clang diagnostic pop
    }
    CGRect screenBounds = screen ? screen.bounds : win.bounds;
    double screenScale = (screen && screen.scale > 0.0) ? screen.scale : 3.0;
    UIWindowScene *mainScene = (g_role == S25U_ROLE_SPRINGBOARD)
        ? [[OneiOSS25UIslandOverlay sharedOverlay] activeMainWindowScene]
        : nil;
    CGRect mainBounds = mainScene ? mainScene.effectiveGeometry.coordinateSpace.bounds : screenBounds;
    if (CGRectIsEmpty(mainBounds)) {
        mainBounds = !CGRectIsEmpty(screenBounds) ? screenBounds : win.bounds;
    }

    CGRect portraitBounds = CGRectMake(0.0, 0.0,
                                       fmin(mainBounds.size.width, mainBounds.size.height),
                                       fmax(mainBounds.size.width, mainBounds.size.height));
    s25u_ui_layout_t portraitLayout = cached_compute_layout(
        portraitBounds.size.width,
        portraitBounds.size.height,
        screenScale);
    if (!portraitLayout.valid) {
        g_in_aperture_layout_subviews = NO;
        return;
    }

    UIWindow *overlayWin = (g_role == S25U_ROLE_SPRINGBOARD)
        ? [OneiOSS25UIslandOverlay sharedOverlay].window
        : nil;
    BOOL isLandscape = detect_foreground_landscape(mainScene, mainBounds, overlayWin);
    if (!isLandscape && win.bounds.size.width > win.bounds.size.height) {
        isLandscape = YES;
    }

    BOOL prevLandscape = g_aperture_landscape;
    BOOL prevExpanded = g_aperture_expanded;
    CGFloat prevAlpha = win.alpha;
    s25u_aperture_transform_t prevAT = g_aperture_transform;

    BOOL isExpanded = NO;
    BOOL foundTargetPill = NO;
    double targetPillW = 0.0;
    double targetPillY = 0.0;
    double targetPillH = 0.0;
    if (win.alpha >= 0.05) {
        // At most one shallow read-only probe (budget 128) per layout pass; never mutate
        // CALayer/transform synchronously inside layoutSubviews.
        scan_system_aperture_window(
            win, portraitBounds, is_system_aperture_curtain_window(win), NO, NO, NULL,
            &isExpanded, &foundTargetPill, &targetPillW, &targetPillY, &targetPillH);
    }

    g_aperture_landscape = isLandscape;
    g_aperture_expanded = isExpanded;
    install_aperture_subview_hooks_once();

    g_desired_aperture_alpha = 1.0;
    if ([objc_getAssociatedObject(win, &kOneiOSHidApertureKey) boolValue]) {
        set_aperture_window_alpha(win, 1.0, NO);
    }

    s25u_aperture_transform_t desiredAT = {1.0, 1.0, 0.0, true};
    if (isLandscape) {
        g_aperture_portrait_dy = 0.0;
    } else if (foundTargetPill) {
        desiredAT = s25u_ui_aperture_transform_for_pill(
            targetPillY, targetPillW, targetPillH, portraitBounds.size.height, &portraitLayout, g_bootargs);
        g_aperture_portrait_dy = s25u_ui_jindo_dy_for_pill(
            targetPillY, targetPillH, &portraitLayout, g_bootargs);
    } else {
        desiredAT = prevAT.valid ? prevAT : fallback_aperture_transform(&portraitLayout, portraitBounds.size.height);
        g_aperture_portrait_dy = portraitLayout.jindo_dy;
    }
    g_aperture_transform = desiredAT;

    CGAffineTransform desiredCGA = desired_aperture_cg_transform(win, desiredAT);
    BOOL needsTransformUpdate = is_axis_aligned_transform(win.transform) &&
                                !transform_matches(win.transform, desiredCGA);
    BOOL atDiffers = !prevAT.valid ||
                     fabs(prevAT.sx - desiredAT.sx) > 0.002 ||
                     fabs(prevAT.sy - desiredAT.sy) > 0.002 ||
                     fabs(prevAT.ty - desiredAT.ty) > 0.05;
    BOOL alphaDiffers = fabs(prevAlpha - win.alpha) > 0.01 ||
                        fabs(win.alpha - g_desired_aperture_alpha) > 0.01;
    BOOL winAnimating = aperture_is_animating(win);

    if (g_role == S25U_ROLE_SPRINGBOARD &&
        (winAnimating || needsTransformUpdate || prevLandscape != isLandscape ||
         prevExpanded != isExpanded || alphaDiffers || atDiffers)) {
        if (winAnimating || isExpanded || g_aperture_expanded) {
            [[OneiOSS25UIslandOverlay sharedOverlay] scheduleSettledRefresh];
        } else {
            [[OneiOSS25UIslandOverlay sharedOverlay] scheduleRefresh];
        }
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

    SEL alpha_sel = @selector(setAlpha:);
    Method alpha_m = class_getInstanceMethod(ap_cls, alpha_sel);
    const char *alpha_enc = alpha_m ? method_getTypeEncoding(alpha_m) : NULL;
    if (alpha_m && alpha_enc && alpha_enc[0] == 'v' &&
        (strchr(alpha_enc, 'd') != NULL || strchr(alpha_enc, 'f') != NULL)) {
        IMP alpha_orig = method_getImplementation(alpha_m);
        if (alpha_orig) {
            g_orig_aperture_set_alpha = (SetAlphaIMP)alpha_orig;
            if (!class_addMethod(ap_cls, alpha_sel, (IMP)hook_aperture_set_alpha, alpha_enc)) {
                method_setImplementation(alpha_m, (IMP)hook_aperture_set_alpha);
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

static CGAffineTransform desired_statusbar_transform(UIWindow *win,
                                                     BOOL *isLandscapeOut,
                                                     double *dyOut) {
    if (isLandscapeOut) {
        *isLandscapeOut = NO;
    }
    if (dyOut) {
        *dyOut = 0.0;
    }
    if (!win) {
        return CGAffineTransformIdentity;
    }

    UIScreen *screen = win.windowScene ? win.windowScene.screen : nil;
    if (!screen) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        screen = [UIScreen mainScreen];
#pragma clang diagnostic pop
    }
    CGRect screenBounds = screen ? screen.bounds : win.bounds;
    double screenScale = (screen && screen.scale > 0.0) ? screen.scale : 3.0;
    UIWindowScene *mainScene = (g_role == S25U_ROLE_SPRINGBOARD)
        ? [[OneiOSS25UIslandOverlay sharedOverlay] activeMainWindowScene]
        : win.windowScene;
    CGRect mainBounds = mainScene ? mainScene.effectiveGeometry.coordinateSpace.bounds : screenBounds;
    if (CGRectIsEmpty(mainBounds)) {
        mainBounds = !CGRectIsEmpty(screenBounds) ? screenBounds : win.bounds;
    }

    CGRect portraitBounds = CGRectMake(0.0, 0.0,
                                       fmin(mainBounds.size.width, mainBounds.size.height),
                                       fmax(mainBounds.size.width, mainBounds.size.height));
    s25u_ui_layout_t portraitLayout = cached_compute_layout(
        portraitBounds.size.width, portraitBounds.size.height, screenScale);
    if (!portraitLayout.valid || !portraitLayout.show_island) {
        return CGAffineTransformIdentity;
    }

    UIWindow *skipWin = (g_role == S25U_ROLE_SPRINGBOARD)
        ? [OneiOSS25UIslandOverlay sharedOverlay].window
        : win;
    BOOL isLandscape = detect_foreground_landscape(mainScene, mainBounds, skipWin);
    if (!isLandscape && win.bounds.size.width > win.bounds.size.height) {
        isLandscape = YES;
    }
    if (!isLandscape) {
        UIInterfaceOrientation wo = safe_objc_interface_orientation(win, "orientation");
        if (wo == UIInterfaceOrientationUnknown) {
            wo = safe_objc_interface_orientation(win, "interfaceOrientation");
        }
        if (wo == UIInterfaceOrientationUnknown) {
            wo = safe_objc_interface_orientation(win, "_windowInterfaceOrientation");
        }
        if (UIInterfaceOrientationIsLandscape(wo)) {
            isLandscape = YES;
        }
    }
    if (isLandscapeOut) {
        *isLandscapeOut = isLandscape;
    }
    if (isLandscape) {
        return CGAffineTransformIdentity;
    }

    double dy = s25u_ui_status_bar_portrait_dy(&portraitLayout, g_bootargs);
    if (dyOut) {
        *dyOut = dy;
    }
    return (dy > 0.0) ? CGAffineTransformMakeTranslation(0.0, -dy) : CGAffineTransformIdentity;
}

static void apply_statusbar_window_transform_if_needed(UIWindow *win,
                                                       BOOL isLandscape,
                                                       const s25u_ui_layout_t *portraitLayout) {
    if (!win || !g_hooked_statusbar_class || ![win isKindOfClass:g_hooked_statusbar_class]) {
        return;
    }
    if (win.layer && win.layer.animationKeys.count > 0) {
        return;
    }
    if (!is_axis_aligned_transform(win.transform) || win.transform.a <= 0.5 || win.transform.d <= 0.5) {
        return;
    }
    double dy = (!isLandscape && portraitLayout && portraitLayout->valid &&
                 portraitLayout->show_island && win.bounds.size.width <= win.bounds.size.height)
                    ? s25u_ui_status_bar_portrait_dy(portraitLayout, g_bootargs)
                    : 0.0;
    g_statusbar_portrait_dy = dy;
    CGAffineTransform desired =
        (dy > 0.0) ? CGAffineTransformMakeTranslation(0.0, -dy) : CGAffineTransformIdentity;
    if (!transform_matches(win.transform, desired)) {
        g_applying_statusbar_transform = YES;
        win.transform = desired;
        g_applying_statusbar_transform = NO;
    }
}

static void hook_statusbar_set_transform(id self_obj, SEL _cmd, CGAffineTransform transform) {
    CGAffineTransform target = transform;
    if (!g_applying_statusbar_transform &&
        g_hooked_statusbar_class && [self_obj isKindOfClass:g_hooked_statusbar_class] &&
        [self_obj isKindOfClass:[UIWindow class]] &&
        is_identity_or_near(transform)) {
        double dy = 0.0;
        CGAffineTransform desired = desired_statusbar_transform((UIWindow *)self_obj, NULL, &dy);
        g_statusbar_portrait_dy = dy;
        if (dy > 0.0) {
            target = desired;
        }
    }
    if (g_orig_statusbar_set_transform) {
        g_orig_statusbar_set_transform(self_obj, _cmd, target);
    }
}

static void hook_statusbar_layout_subviews(id self_obj, SEL _cmd) {
    if (g_orig_statusbar_layout_subviews) {
        g_orig_statusbar_layout_subviews(self_obj, _cmd);
    }
    if (g_in_statusbar_layout_subviews ||
        !g_hooked_statusbar_class || ![self_obj isKindOfClass:g_hooked_statusbar_class] ||
        ![self_obj isKindOfClass:[UIWindow class]]) {
        return;
    }
    UIWindow *win = (UIWindow *)self_obj;
    if (win.hidden) {
        return;
    }
    g_in_statusbar_layout_subviews = YES;

    double dy = 0.0;
    CGAffineTransform desired = desired_statusbar_transform(win, NULL, &dy);
    g_statusbar_portrait_dy = dy;
    if ((!win.layer || win.layer.animationKeys.count == 0) &&
        is_axis_aligned_transform(win.transform) &&
        win.transform.a > 0.5 && win.transform.d > 0.5 &&
        !transform_matches(win.transform, desired)) {
        g_applying_statusbar_transform = YES;
        win.transform = desired;
        g_applying_statusbar_transform = NO;
    }

    g_in_statusbar_layout_subviews = NO;
}

static void install_statusbar_window_hooks_once(Class candidate) {
    if (g_hooked_statusbar_class) {
        return;
    }
    if (g_role != S25U_ROLE_SPRINGBOARD && g_role != S25U_ROLE_UI_APP) {
        return;
    }
    Class ui_win_cls = [UIWindow class];
    Class ui_view_cls = [UIView class];
    const char *target_name = (g_role == S25U_ROLE_SPRINGBOARD) ? "SBStatusBarWindow" : "UIStatusBarWindow";
    Class sb_cls = objc_getClass(target_name);
    if (!sb_cls && candidate && candidate != ui_win_cls && candidate != ui_view_cls &&
        [candidate isSubclassOfClass:ui_win_cls]) {
        NSString *cname = NSStringFromClass(candidate);
        if (cname && [cname isEqualToString:[NSString stringWithUTF8String:target_name]]) {
            sb_cls = candidate;
        }
    }
    if (!sb_cls || sb_cls == ui_win_cls || sb_cls == ui_view_cls ||
        ![sb_cls isSubclassOfClass:ui_win_cls]) {
        return;
    }

    SEL tx_sel = @selector(setTransform:);
    Method tx_m = class_getInstanceMethod(sb_cls, tx_sel);
    const char *tx_enc = tx_m ? method_getTypeEncoding(tx_m) : NULL;
    if (tx_m && tx_enc && tx_enc[0] == 'v' && strstr(tx_enc, "CGAffineTransform") != NULL) {
        IMP tx_orig = method_getImplementation(tx_m);
        if (tx_orig && tx_orig != (IMP)hook_statusbar_set_transform) {
            g_orig_statusbar_set_transform = (SetTransformIMP)tx_orig;
            if (!class_addMethod(sb_cls, tx_sel, (IMP)hook_statusbar_set_transform, tx_enc)) {
                method_setImplementation(tx_m, (IMP)hook_statusbar_set_transform);
            }
        }
    }

    SEL ls_sel = @selector(layoutSubviews);
    Method ls_m = class_getInstanceMethod(sb_cls, ls_sel);
    const char *ls_enc = ls_m ? method_getTypeEncoding(ls_m) : NULL;
    if (ls_m && ls_enc && ls_enc[0] == 'v') {
        IMP ls_orig = method_getImplementation(ls_m);
        if (ls_orig && ls_orig != (IMP)hook_statusbar_layout_subviews) {
            g_orig_statusbar_layout_subviews = (LayoutSubviewsIMP)ls_orig;
            if (!class_addMethod(sb_cls, ls_sel, (IMP)hook_statusbar_layout_subviews, ls_enc)) {
                method_setImplementation(ls_m, (IMP)hook_statusbar_layout_subviews);
            }
        }
    }

    g_hooked_statusbar_class = sb_cls;
}

typedef id (*DLMakerIMP)(id, SEL, id, SEL);
typedef id (*DLWithDisplayIMP)(id, SEL, id, id, SEL);
typedef void (*DLSetFPSIMP)(id, SEL, long);
typedef void (*DLSetRangeIMP)(id, SEL, CAFrameRateRange);

static DLMakerIMP g_orig_dl_made = NULL;
static DLWithDisplayIMP g_orig_dl_with_display = NULL;
static DLSetFPSIMP g_orig_dl_fps = NULL;
static DLSetRangeIMP g_orig_dl_range = NULL;
static BOOL g_dl_hooks_installed = NO;
static atomic_bool g_dl_logged_promoted = false;
static const char kOneiOSDLFullKey = 0;

static BOOL dl_imp_in_metal_plugin(IMP imp) {
    if (!imp) {
        return NO;
    }
    Dl_info info;
    if (dladdr((const void *)imp, &info) && info.dli_fname) {
        if (strstr(info.dli_fname, "NativeAdreno") != NULL) {
            return YES;
        }
    }
    return NO;
}

static id hook_dl_mark(id link, id target) {
    if (!link || !target) {
        return link;
    }
    Class of = object_getClass(target);
    const char *name = of ? class_getName(of) : NULL;
    if (name && strstr(name, "InProcessAnimationManager") != NULL) {
        objc_setAssociatedObject(link, &kOneiOSDLFullKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    return link;
}

static id hook_dl_made(id self_obj, SEL _cmd, id target, SEL action) {
    id link = g_orig_dl_made ? g_orig_dl_made(self_obj, _cmd, target, action) : nil;
    return hook_dl_mark(link, target);
}

static id hook_dl_with_display(id self_obj, SEL _cmd, id display, id target, SEL action) {
    id link = g_orig_dl_with_display ? g_orig_dl_with_display(self_obj, _cmd, display, target, action) : nil;
    return hook_dl_mark(link, target);
}

static void hook_dl_fps(id self_obj, SEL _cmd, long asked) {
    if (self_obj && [objc_getAssociatedObject(self_obj, &kOneiOSDLFullKey) boolValue]) {
        if (asked > 0 && asked < 120 && !atomic_exchange(&g_dl_logged_promoted, true)) {
            os_log(OS_LOG_DEFAULT,
                   "oneios-s25u-ui: display-links %{public}s InProcessAnimationManager promoted to 120Hz (asked fps=%ld)",
                   getprogname() ?: "?", asked);
        }
        asked = 0;
    }
    if (g_orig_dl_fps) {
        g_orig_dl_fps(self_obj, _cmd, asked);
    }
}

static void hook_dl_range(id self_obj, SEL _cmd, CAFrameRateRange asked) {
    if (self_obj && [objc_getAssociatedObject(self_obj, &kOneiOSDLFullKey) boolValue]) {
        if (asked.preferred > 0.0f && asked.preferred < 120.0f &&
            !atomic_exchange(&g_dl_logged_promoted, true)) {
            os_log(OS_LOG_DEFAULT,
                   "oneios-s25u-ui: display-links %{public}s InProcessAnimationManager promoted to 120Hz (asked %.0f..%.0f, %.0f)",
                   getprogname() ?: "?",
                   (double)asked.minimum, (double)asked.maximum, (double)asked.preferred);
        }
        asked = CAFrameRateRangeDefault;
    }
    if (g_orig_dl_range) {
        g_orig_dl_range(self_obj, _cmd, asked);
    }
}

static BOOL displaylink_swizzle_enabled(void) {
    const char *dl_env = getenv("ONEIOS_S25U_UI_DISPLAYLINK");
    return dl_env && strcmp(dl_env, "1") == 0 &&
           strstr(g_bootargs, "oneios-dl-full=0") == NULL;
}

static void install_displaylink_120hz_hooks_once(void) {
    if (g_dl_hooks_installed || g_role != S25U_ROLE_UI_APP ||
        !displaylink_swizzle_enabled()) {
        return;
    }
    Class linkCls = objc_getClass("CADisplayLink");
    if (!linkCls) {
        return;
    }
    Method f = class_getInstanceMethod(linkCls, sel_registerName("setPreferredFramesPerSecond:"));
    Method r = class_getInstanceMethod(linkCls, sel_registerName("setPreferredFrameRateRange:"));
    Method m = class_getClassMethod(linkCls, sel_registerName("displayLinkWithTarget:selector:"));
    Method d = class_getClassMethod(linkCls, sel_registerName("displayLinkWithDisplay:target:selector:"));

    const char *fEnc = f ? method_getTypeEncoding(f) : NULL;
    const char *rEnc = r ? method_getTypeEncoding(r) : NULL;
    const char *mEnc = m ? method_getTypeEncoding(m) : NULL;
    const char *dEnc = d ? method_getTypeEncoding(d) : NULL;

    if (!f || !fEnc || fEnc[0] != 'v' ||
        (strchr(fEnc, 'q') == NULL && strchr(fEnc, 'l') == NULL && strchr(fEnc, 'i') == NULL)) {
        return;
    }
    if (!r || !rEnc || rEnc[0] != 'v' || strstr(rEnc, "CAFrameRateRange") == NULL) {
        return;
    }
    BOOL hasM = (m && mEnc && mEnc[0] == '@');
    BOOL hasD = (d && dEnc && dEnc[0] == '@');
    int makers = (hasM ? 1 : 0) + (hasD ? 1 : 0);
    if (makers == 0) {
        return;
    }

    IMP fOrig = method_getImplementation(f);
    IMP rOrig = method_getImplementation(r);
    if (dl_imp_in_metal_plugin(fOrig) || dl_imp_in_metal_plugin(rOrig)) {
        g_dl_hooks_installed = YES;
        os_log(OS_LOG_DEFAULT,
               "oneios-s25u-ui: display-links already hooked by NativeAdrenoMetal in %{public}s",
               getprogname() ?: "?");
        return;
    }

    if (fOrig && fOrig != (IMP)hook_dl_fps) {
        g_orig_dl_fps = (DLSetFPSIMP)method_setImplementation(f, (IMP)hook_dl_fps);
    }
    if (rOrig && rOrig != (IMP)hook_dl_range) {
        g_orig_dl_range = (DLSetRangeIMP)method_setImplementation(r, (IMP)hook_dl_range);
    }
    if (hasM) {
        IMP mOrig = method_getImplementation(m);
        if (mOrig && mOrig != (IMP)hook_dl_made) {
            g_orig_dl_made = (DLMakerIMP)method_setImplementation(m, (IMP)hook_dl_made);
        }
    }
    if (hasD) {
        IMP dOrig = method_getImplementation(d);
        if (dOrig && dOrig != (IMP)hook_dl_with_display) {
            g_orig_dl_with_display = (DLWithDisplayIMP)method_setImplementation(d, (IMP)hook_dl_with_display);
        }
    }
    g_dl_hooks_installed = YES;
    os_log(OS_LOG_DEFAULT,
           "oneios-s25u-ui: display-links hooked in %{public}s (makers=%d)",
           getprogname() ?: "?", makers);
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

        SEL mm_sel = sel_registerName("_nativePointsPerMillimeter");
        Method mm_m = class_getInstanceMethod(scr_cls, mm_sel);
        const char *mm_enc = mm_m ? method_getTypeEncoding(mm_m) : NULL;
        if (mm_m && mm_enc && mm_enc[0] == 'd') {
            IMP mm_orig = method_getImplementation(mm_m);
            if (mm_orig && mm_orig != (IMP)hook_screen_native_points_per_mm) {
                g_orig_screen_native_points_per_mm = (ScreenDoubleIMP)mm_orig;
                if (!class_addMethod(scr_cls, mm_sel, (IMP)hook_screen_native_points_per_mm, mm_enc)) {
                    method_setImplementation(mm_m, (IMP)hook_screen_native_points_per_mm);
                }
            }
        }

        SEL ppi_sel = sel_registerName("_pointsPerInch");
        Method ppi_m = class_getInstanceMethod(scr_cls, ppi_sel);
        const char *ppi_enc = ppi_m ? method_getTypeEncoding(ppi_m) : NULL;
        if (ppi_m && ppi_enc && ppi_enc[0] == 'd') {
            IMP ppi_orig = method_getImplementation(ppi_m);
            if (ppi_orig && ppi_orig != (IMP)hook_screen_points_per_inch) {
                g_orig_screen_points_per_inch = (ScreenDoubleIMP)ppi_orig;
                if (!class_addMethod(scr_cls, ppi_sel, (IMP)hook_screen_points_per_inch, ppi_enc)) {
                    method_setImplementation(ppi_m, (IMP)hook_screen_points_per_inch);
                }
            }
        }
    }
    if (g_role == S25U_ROLE_SPRINGBOARD) {
        install_aperture_window_hook_once(Nil);
        install_aperture_subview_hooks_once();
        install_statusbar_window_hooks_once(Nil);
    } else if (g_role == S25U_ROLE_UI_APP) {
        install_statusbar_window_hooks_once(Nil);
        if (displaylink_swizzle_enabled()) {
            install_displaylink_120hz_hooks_once();
        }
    }
    if (s25u_ui_role_hosts_keyboard_dock(g_role)) {
        install_kbd_dock_hooks_once(NO);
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
                static BOOL s_logged_clock_rect = NO;
                if (!s_logged_clock_rect) {
                    s_logged_clock_rect = YES;
                    os_log(OS_LOG_DEFAULT,
                           "oneios-s25u-ui: statusbar-clock rect=(%.1f,%.1f %.1fx%.1f) dy=%.1f",
                           (double)f.origin.x, (double)f.origin.y,
                           (double)f.size.width, (double)f.size.height,
                           g_statusbar_portrait_dy);
                }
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

static BOOL detect_foreground_landscape(UIWindowScene *scene, CGRect bounds, UIWindow *overlayWin) {
    UIInterfaceOrientation effectiveOrient =
        scene ? scene.effectiveGeometry.interfaceOrientation : UIInterfaceOrientationUnknown;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    UIInterfaceOrientation sceneOrient = scene ? scene.interfaceOrientation : UIInterfaceOrientationUnknown;
#pragma clang diagnostic pop
    UIApplication *app = [UIApplication sharedApplication];
    UIInterfaceOrientation appActiveOrient = safe_objc_interface_orientation(app, "activeInterfaceOrientation");
    if (UIInterfaceOrientationIsLandscape(effectiveOrient) ||
        UIInterfaceOrientationIsLandscape(sceneOrient) ||
        UIInterfaceOrientationIsLandscape(appActiveOrient) ||
        (bounds.size.width > bounds.size.height)) {
        return YES;
    }

    NSSet<UIScene *> *allScenes = app ? app.connectedScenes : nil;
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
            return YES;
        }
        for (UIWindow *w in ws.windows) {
            if ((overlayWin && w == overlayWin) || w.hidden || w.alpha < 0.05 ||
                is_system_aperture_window(w)) {
                continue;
            }
            CGRect wb = w.bounds;
            if (wb.size.width > wb.size.height && wb.size.height >= 300.0) {
                return YES;
            }
            UIInterfaceOrientation wo = safe_objc_interface_orientation(w, "interfaceOrientation");
            if (wo == UIInterfaceOrientationUnknown) {
                wo = safe_objc_interface_orientation(w, "_windowInterfaceOrientation");
            }
            if (UIInterfaceOrientationIsLandscape(wo)) {
                return YES;
            }
        }
    }
    return NO;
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

static BOOL is_expanded_aperture_node(UIView *view, CALayer *layer, CGRect rect, CGRect coordBounds) {
    if (CGRectIsNull(rect) || CGRectIsEmpty(rect)) {
        return NO;
    }
    if (!s25u_ui_is_island_rect((double)rect.origin.x, (double)rect.origin.y,
                                (double)rect.size.width, (double)rect.size.height,
                                (double)coordBounds.size.width, (double)coordBounds.size.height)) {
        return NO;
    }
    BOOL isContainer = NO;
    if (view) {
        Class containerCls = objc_getClass("SBSystemApertureContainerView");
        if (containerCls && [view isKindOfClass:containerCls]) {
            isContainer = YES;
        } else if ([NSStringFromClass([view class]) isEqualToString:@"SBSystemApertureContainerView"]) {
            isContainer = YES;
        }
    }
    CGFloat bgAlpha = (layer && layer.backgroundColor) ? CGColorGetAlpha(layer.backgroundColor) : 0.0;
    if (!isContainer && bgAlpha <= 0.01) {
        return NO;
    }
    return !s25u_ui_is_idle_aperture_size((double)rect.size.width, (double)rect.size.height);
}

static BOOL is_gain_map_class_name(NSString *clsName) {
    if (!clsName) {
        return NO;
    }
    return [clsName isEqualToString:@"_SBGainMapView"] ||
           [clsName isEqualToString:@"_SBSystemApertureGainMapView"] ||
           [clsName containsString:@"GainMapView"];
}

static BOOL is_keyline_backdrop_class_name(NSString *clsName) {
    return clsName && [clsName isEqualToString:@"_SBAdaptiveKeyLineBackdropView"];
}

static BOOL is_luma_backdrop_class_name(NSString *clsName) {
    return clsName && [clsName isEqualToString:@"_UILumaTrackingBackdropView"];
}

static BOOL is_aperture_capsule_class_name(NSString *clsName) {
    if (!clsName) {
        return NO;
    }
    return [clsName hasPrefix:@"SBSystemAperture"] ||
           [clsName hasPrefix:@"_SB"] ||
           [clsName hasPrefix:@"_UILumaTrackingBackdrop"];
}

static void enforce_aperture_subview_capsule(UIView *view, BOOL isKeyLine) {
    if (!view || is_provided_view_container_name(NSStringFromClass([view class]))) {
        return;
    }
    // Never mutate layer/view geometry while expanded or during an active composite
    // UIKit/AnimationKit animation transaction (triggers AnimationKit decomposition faults
    // and re-entrant layout hangs in SpringBoard). Never attach CAShapeLayer layer.mask to live
    // CABackdropLayers; rely on hardware-accelerated cornerRadius + kCACornerCurveCircular.
    if (g_aperture_expanded || is_in_active_animation_transaction() || layer_or_window_is_animating(view.layer, view)) {
        if (g_role == S25U_ROLE_SPRINGBOARD && !g_aperture_expanded) {
            [[OneiOSS25UIslandOverlay sharedOverlay] scheduleSettledRefresh];
        }
        return;
    }
    if (isKeyLine) {
        if (g_aperture_landscape) {
            if (!view.hidden || view.alpha > 0.0) {
                view.hidden = YES;
                view.alpha = 0.0;
            }
            if (![objc_getAssociatedObject(view, &kOneiOSHidKeyLineKey) boolValue]) {
                objc_setAssociatedObject(view, &kOneiOSHidKeyLineKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            }
            return;
        }
        if ([objc_getAssociatedObject(view, &kOneiOSHidKeyLineKey) boolValue]) {
            if (view.hidden || view.alpha < 0.99) {
                view.hidden = NO;
                view.alpha = 1.0;
            }
            objc_setAssociatedObject(view, &kOneiOSHidKeyLineKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
    }
    CGRect b = view.bounds;
    if (b.size.width < 30.0 || b.size.height < 20.0 || b.size.width > 440.0 || b.size.height > 220.0) {
        return;
    }
    CGFloat targetR = (CGFloat)s25u_ui_pill_corner_radius((double)b.size.width, (double)b.size.height);
    if (fabs(view.layer.cornerRadius - targetR) > 0.25 ||
        !view.layer.masksToBounds ||
        view.layer.cornerCurve != kCACornerCurveCircular ||
        !view.clipsToBounds) {
        [CATransaction begin];
        [CATransaction setDisableActions:YES];
        view.clipsToBounds = YES;
        view.layer.cornerRadius = targetR;
        view.layer.cornerCurve = kCACornerCurveCircular;
        view.layer.masksToBounds = YES;
        [CATransaction commit];
    }
}

typedef struct {
    const char *name;
    BOOL isKeyLine;
    BOOL installed;
    LayoutSubviewsIMP orig;
} s25u_subview_hook_t;

static s25u_subview_hook_t g_aperture_subview_hooks[5] = {
    { "SBSystemApertureContainerView",        NO,  NO, NULL },
    { "_SBAdaptiveKeyLineBackdropView",       YES, NO, NULL },
    { "_SBSystemApertureMagiciansCurtainView", NO,  NO, NULL },
    { "_UILumaTrackingBackdropView",          NO,  NO, NULL },
    { "_SBSystemApertureContentBorderView",   NO,  NO, NULL },
};

static void handle_aperture_subview_layout(size_t idx, id self_obj, SEL _cmd) {
    if (g_aperture_subview_hooks[idx].orig) {
        g_aperture_subview_hooks[idx].orig(self_obj, _cmd);
    }
    static BOOL s_in_subview_layout = NO;
    if (s_in_subview_layout || g_in_aperture_layout_subviews || ![self_obj isKindOfClass:[UIView class]]) {
        return;
    }
    s_in_subview_layout = YES;
    UIView *view = (UIView *)self_obj;
    if (idx == 0) {
        for (UIView *sub in view.subviews) {
            NSString *subCls = NSStringFromClass([sub class]);
            if (is_gain_map_class_name(subCls) &&
                (!sub.hidden || sub.alpha > 0.0 || !sub.layer.hidden) &&
                sub.layer.animationKeys.count == 0) {
                sub.hidden = YES;
                sub.alpha = 0.0;
                sub.layer.hidden = YES;
            }
        }
    }
    enforce_aperture_subview_capsule(view, g_aperture_subview_hooks[idx].isKeyLine);
    s_in_subview_layout = NO;
}

static void hook_ap_subview_0(id self_obj, SEL _cmd) { handle_aperture_subview_layout(0, self_obj, _cmd); }
static void hook_ap_subview_1(id self_obj, SEL _cmd) { handle_aperture_subview_layout(1, self_obj, _cmd); }
static void hook_ap_subview_2(id self_obj, SEL _cmd) { handle_aperture_subview_layout(2, self_obj, _cmd); }
static void hook_ap_subview_3(id self_obj, SEL _cmd) { handle_aperture_subview_layout(3, self_obj, _cmd); }
static void hook_ap_subview_4(id self_obj, SEL _cmd) { handle_aperture_subview_layout(4, self_obj, _cmd); }

static void install_aperture_subview_hooks_once(void) {
    if (g_role != S25U_ROLE_SPRINGBOARD) {
        return;
    }
    static const IMP hook_imps[5] = {
        (IMP)hook_ap_subview_0,
        (IMP)hook_ap_subview_1,
        (IMP)hook_ap_subview_2,
        (IMP)hook_ap_subview_3,
        (IMP)hook_ap_subview_4,
    };
    Class uiViewCls = [UIView class];
    SEL lsSel = @selector(layoutSubviews);
    for (size_t i = 0; i < 5; i++) {
        if (g_aperture_subview_hooks[i].installed) {
            continue;
        }
        Class cls = objc_getClass(g_aperture_subview_hooks[i].name);
        if (!cls || cls == uiViewCls || ![cls isSubclassOfClass:uiViewCls]) {
            continue;
        }
        Method m = class_getInstanceMethod(cls, lsSel);
        const char *enc = m ? method_getTypeEncoding(m) : NULL;
        if (!m || !enc || enc[0] != 'v') {
            continue;
        }
        IMP orig = method_getImplementation(m);
        if (orig && orig != hook_imps[i]) {
            g_aperture_subview_hooks[i].orig = (LayoutSubviewsIMP)orig;
            if (!class_addMethod(cls, lsSel, hook_imps[i], enc)) {
                method_setImplementation(m, hook_imps[i]);
            }
        }
        g_aperture_subview_hooks[i].installed = YES;
    }
}

static void scan_system_aperture_layer(CALayer *layer,
                                       CALayer *ownerLayer,
                                       UIWindow *win,
                                       CGRect coordBounds,
                                       BOOL isCurtain,
                                       BOOL applyRounding,
                                       BOOL ignoreRootAlpha,
                                       NSUInteger depth,
                                       NSUInteger *budget,
                                       NSMutableSet<NSValue *> *visited,
                                       BOOL *foundPillOut,
                                       BOOL *expandedOut,
                                       BOOL *foundTargetPillOut,
                                       int *targetPillPrioOut,
                                       double *targetPillWOut,
                                       double *targetPillYOut,
                                       double *targetPillHOut) {
    if (!layer || !win || !budget || *budget == 0 || depth > 12) {
        return;
    }
    if (!applyRounding && !foundPillOut && !foundTargetPillOut && expandedOut && *expandedOut) {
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
    NSString *viewClsName = view ? NSStringFromClass([view class]) : nil;
    BOOL canMutateNode = applyRounding && !g_aperture_expanded &&
                         !is_provided_view_container_name(viewClsName) &&
                         !is_in_active_animation_transaction() &&
                         !layer_or_window_is_animating(layer, view);
    if (view && is_gain_map_class_name(viewClsName)) {
        if (canMutateNode && (!view.hidden || view.alpha > 0.0 || !layer.hidden)) {
            view.hidden = YES;
            view.alpha = 0.0;
            layer.hidden = YES;
        }
        return;
    }
    if (view && is_keyline_backdrop_class_name(viewClsName)) {
        if (g_aperture_landscape) {
            if (canMutateNode) {
                if (!view.hidden || view.alpha > 0.0) {
                    view.hidden = YES;
                    view.alpha = 0.0;
                }
                if (![objc_getAssociatedObject(view, &kOneiOSHidKeyLineKey) boolValue]) {
                    objc_setAssociatedObject(view, &kOneiOSHidKeyLineKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                }
            }
            return;
        }
        if (canMutateNode && [objc_getAssociatedObject(view, &kOneiOSHidKeyLineKey) boolValue]) {
            if (view.hidden || view.alpha < 0.99) {
                view.hidden = NO;
                view.alpha = 1.0;
            }
            objc_setAssociatedObject(view, &kOneiOSHidKeyLineKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        }
    }
    BOOL checkAlpha = !(ignoreRootAlpha && depth == 0);
    if (layer.hidden || (checkAlpha && layer.opacity < 0.05f)) {
        return;
    }
    if (view && (view.hidden || (checkAlpha && view.alpha < 0.05))) {
        return;
    }
    (*budget)--;

    BOOL canMutateLayer = canMutateNode;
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
                    if (expandedOut && !*expandedOut &&
                        is_expanded_aperture_node(view, layer, pbWin, coordBounds)) {
                        *expandedOut = YES;
                    }
                    if (canMutateLayer) {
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
    }

    CGRect rect = convert_layer_rect_to_window(layer, ownerLayer, win, layer.bounds);
    CGFloat oldCR = layer.cornerRadius;
    CGFloat bgAlpha = layer.backgroundColor ? CGColorGetAlpha(layer.backgroundColor) : 0.0;
    if (!CGRectIsNull(rect) && !CGRectIsEmpty(rect) &&
        s25u_ui_is_island_rect((double)rect.origin.x, (double)rect.origin.y,
                               (double)rect.size.width, (double)rect.size.height,
                               (double)coordBounds.size.width, (double)coordBounds.size.height)) {
        if (foundPillOut &&
            ((bgAlpha > 0.01) || (layer.contents != nil) || (layer.cornerRadius > 0.0) ||
             (viewClsName && is_aperture_capsule_class_name(viewClsName)))) {
            *foundPillOut = YES;
        }
        if (foundTargetPillOut && targetPillPrioOut) {
            BOOL isContainer = viewClsName && [viewClsName isEqualToString:@"SBSystemApertureContainerView"];
            BOOL isCurtainView = viewClsName && [viewClsName isEqualToString:@"_SBSystemApertureMagiciansCurtainView"];
            BOOL isKeyLine = is_keyline_backdrop_class_name(viewClsName);
            int prio = 0;
            if (isContainer) {
                prio = 3;
            } else if (isCurtainView) {
                prio = 2;
            } else if (!isKeyLine &&
                       (is_luma_backdrop_class_name(viewClsName) ||
                        (viewClsName && [viewClsName isEqualToString:@"_SBSystemApertureContentBorderView"]) ||
                        bgAlpha > 0.01 ||
                        (isCurtain && layer.cornerRadius > 0.0))) {
                prio = 1;
            }
            if (prio > 0 && (!*foundTargetPillOut || prio > *targetPillPrioOut)) {
                *foundTargetPillOut = YES;
                *targetPillPrioOut = prio;
                if (targetPillWOut) {
                    *targetPillWOut = (double)rect.size.width;
                }
                if (targetPillYOut) {
                    *targetPillYOut = (double)rect.origin.y;
                }
                if (targetPillHOut) {
                    *targetPillHOut = (double)rect.size.height;
                }
            }
        }
        BOOL nodeExpanded = is_expanded_aperture_node(view, layer, rect, coordBounds);
        if (expandedOut && !*expandedOut && nodeExpanded) {
            *expandedOut = YES;
        }
        if (canMutateLayer && !nodeExpanded) {
            CGFloat targetR = (CGFloat)s25u_ui_pill_corner_radius((double)rect.size.width,
                                                                   (double)rect.size.height);
            BOOL forceCapsule = isCurtain || (viewClsName && is_aperture_capsule_class_name(viewClsName));
            BOOL hasVisibleContent =
                (bgAlpha > 0.01) ||
                (layer.contents != nil) ||
                forceCapsule ||
                (layer.cornerRadius > 0.0) ||
                (layer.sublayers.count > 0);
            if (hasVisibleContent &&
                (fabs(layer.cornerRadius - targetR) > 0.25 ||
                 !layer.masksToBounds ||
                 layer.cornerCurve != kCACornerCurveCircular ||
                 (view && !view.clipsToBounds))) {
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
        }
    } else if (canMutateLayer && shapeMatched) {
        CGFloat shapeR = (CGFloat)s25u_ui_pill_corner_radius((double)pbWin.size.width,
                                                              (double)pbWin.size.height);
        log_aperture_node_once(isCurtain, view ? [view class] : [layer class],
                               pbWin, shapeOldCR, shapeR,
                               layer.masksToBounds, (layer.mask != nil),
                               YES, bgAlpha);
    }

    if (layer.mask && *budget > 0) {
        scan_system_aperture_layer(layer.mask, layer, win, coordBounds, isCurtain,
                                   applyRounding, ignoreRootAlpha,
                                   depth + 1, budget, visited,
                                   foundPillOut, expandedOut,
                                   foundTargetPillOut, targetPillPrioOut,
                                   targetPillWOut, targetPillYOut, targetPillHOut);
    }

    NSArray<CALayer *> *sublayers = [layer.sublayers copy];
    for (CALayer *sub in sublayers) {
        if (*budget == 0 || (!applyRounding && !foundPillOut && !foundTargetPillOut && expandedOut && *expandedOut)) {
            break;
        }
        scan_system_aperture_layer(sub, nil, win, coordBounds, isCurtain,
                                   applyRounding, ignoreRootAlpha,
                                   depth + 1, budget, visited,
                                   foundPillOut, expandedOut,
                                   foundTargetPillOut, targetPillPrioOut,
                                   targetPillWOut, targetPillYOut, targetPillHOut);
    }

    if (view) {
        NSArray<UIView *> *subviews = [view.subviews copy];
        for (UIView *subView in subviews) {
            if (*budget == 0 || (!applyRounding && !foundPillOut && !foundTargetPillOut && expandedOut && *expandedOut)) {
                break;
            }
            NSString *subCls = NSStringFromClass([subView class]);
            if (is_gain_map_class_name(subCls)) {
                if (canMutateLayer && (!subView.hidden || subView.alpha > 0.0 || !subView.layer.hidden) &&
                    subView.layer.animationKeys.count == 0) {
                    subView.hidden = YES;
                    subView.alpha = 0.0;
                    subView.layer.hidden = YES;
                }
                continue;
            }
            if (subView.hidden || subView.alpha < 0.05) {
                continue;
            }
            scan_system_aperture_layer(subView.layer, nil, win, coordBounds, isCurtain,
                                       applyRounding, ignoreRootAlpha,
                                       depth + 1, budget, visited,
                                       foundPillOut, expandedOut,
                                       foundTargetPillOut, targetPillPrioOut,
                                       targetPillWOut, targetPillYOut, targetPillHOut);
        }
    }
}

static void scan_system_aperture_window(UIWindow *win,
                                        CGRect screenBounds,
                                        BOOL isCurtain,
                                        BOOL applyRounding,
                                        BOOL ignoreRootAlpha,
                                        BOOL *foundPillOut,
                                        BOOL *expandedOut,
                                        BOOL *foundTargetPillOut,
                                        double *targetPillWOut,
                                        double *targetPillYOut,
                                        double *targetPillHOut) {
    if (!win || win.hidden || (!ignoreRootAlpha && win.alpha < 0.05)) {
        return;
    }
    NSUInteger budget = 128;
    NSMutableSet<NSValue *> *visited = [[NSMutableSet alloc] init];
    CGRect coordBounds = (win.bounds.size.width >= 300.0 && win.bounds.size.height >= 300.0)
        ? win.bounds
        : screenBounds;
    int targetPrio = 0;
    scan_system_aperture_layer(win.layer, nil, win, coordBounds, isCurtain,
                               applyRounding, ignoreRootAlpha,
                               0, &budget, visited,
                               foundPillOut, expandedOut,
                               foundTargetPillOut, &targetPrio,
                               targetPillWOut, targetPillYOut, targetPillHOut);
}

static void apply_aperture_windows_state(const s25u_ui_layout_t *portraitLayout,
                                         BOOL isLandscape,
                                         CGRect screenBounds,
                                         BOOL *nativeApertureOut,
                                         CGFloat *apertureLevelOut,
                                         BOOL *expandedApertureOut) {
    g_aperture_landscape = isLandscape;
    install_aperture_subview_hooks_once();

    BOOL shouldHide = !g_island_enabled;
    g_desired_aperture_alpha = shouldHide ? 0.0 : 1.0;

    NSMutableArray<UIWindow *> *activeApertureWindows = [NSMutableArray array];
    BOOL anyExpanded = NO;
    BOOL foundTargetPill = NO;
    double targetPillW = 0.0;
    double targetPillY = 0.0;
    double targetPillH = 0.0;

    BOOL inAnimTx = is_in_active_animation_transaction();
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
            if (shouldHide) {
                set_aperture_window_alpha(w, 0.0, YES);
                if (inAnimTx || aperture_is_animating(w)) {
                    if (g_role == S25U_ROLE_SPRINGBOARD) {
                        [[OneiOSS25UIslandOverlay sharedOverlay] scheduleSettledRefresh];
                    }
                } else if (is_axis_aligned_transform(w.transform) &&
                           !transform_matches(w.transform, CGAffineTransformIdentity)) {
                    g_applying_aperture_transform = YES;
                    w.transform = CGAffineTransformIdentity;
                    g_applying_aperture_transform = NO;
                }
                continue;
            }

            if (isCurtain ||
                [objc_getAssociatedObject(w, &kOneiOSHidApertureKey) boolValue]) {
                set_aperture_window_alpha(w, 1.0, NO);
            }

            if (!w.hidden && w.alpha >= 0.05) {
                [activeApertureWindows addObject:w];
                BOOL winFound = NO;
                BOOL winExpanded = NO;
                BOOL winTarget = NO;
                double winTargetW = 0.0;
                double winTargetY = 0.0;
                double winTargetH = 0.0;
                BOOL allowRounding = (!anyExpanded && !g_aperture_expanded && !inAnimTx && !aperture_is_animating(w));
                scan_system_aperture_window(
                    w, screenBounds, isCurtain, allowRounding, NO, &winFound, &winExpanded,
                    &winTarget, &winTargetW, &winTargetY, &winTargetH);
                if (winTarget && (!foundTargetPill || !isCurtain)) {
                    foundTargetPill = YES;
                    targetPillW = winTargetW;
                    targetPillY = winTargetY;
                    targetPillH = winTargetH;
                }
                if (winFound) {
                    if (nativeApertureOut) {
                        *nativeApertureOut = YES;
                    }
                    if (apertureLevelOut && w.windowLevel > *apertureLevelOut) {
                        *apertureLevelOut = w.windowLevel;
                    }
                }
                if (winExpanded) {
                    anyExpanded = YES;
                }
            }
        }
    }

    g_aperture_expanded = shouldHide ? NO : anyExpanded;
    if (expandedApertureOut) {
        *expandedApertureOut = g_aperture_expanded;
    }

    if (shouldHide) {
        g_aperture_portrait_dy = 0.0;
        g_aperture_transform = (s25u_aperture_transform_t){1.0, 1.0, 0.0, true};
        return;
    }

    if (isLandscape) {
        g_aperture_portrait_dy = 0.0;
        g_aperture_transform = (s25u_aperture_transform_t){1.0, 1.0, 0.0, true};
    } else if (foundTargetPill && portraitLayout && portraitLayout->valid) {
        g_aperture_transform = s25u_ui_aperture_transform_for_pill(
            targetPillY, targetPillW, targetPillH, screenBounds.size.height, portraitLayout, g_bootargs);
        g_aperture_portrait_dy = s25u_ui_jindo_dy_for_pill(
            targetPillY, targetPillH, portraitLayout, g_bootargs);
    } else if (portraitLayout && portraitLayout->valid) {
        g_aperture_transform = fallback_aperture_transform(portraitLayout, screenBounds.size.height);
        g_aperture_portrait_dy = portraitLayout->jindo_dy;
    } else {
        g_aperture_portrait_dy = 0.0;
        g_aperture_transform = (s25u_aperture_transform_t){1.0, 1.0, 0.0, false};
    }

    BOOL deferredForAnimation = NO;
    for (UIWindow *w in activeApertureWindows) {
        if (inAnimTx || aperture_is_animating(w)) {
            deferredForAnimation = YES;
            continue;
        }
        if (anyExpanded || g_aperture_expanded) {
            continue;
        }
        CGAffineTransform desired = desired_aperture_cg_transform(w, g_aperture_transform);
        if (is_axis_aligned_transform(w.transform) && !transform_matches(w.transform, desired)) {
            g_applying_aperture_transform = YES;
            w.transform = desired;
            g_applying_aperture_transform = NO;
        }
    }
    if (deferredForAnimation && g_role == S25U_ROLE_SPRINGBOARD) {
        [[OneiOSS25UIslandOverlay sharedOverlay] scheduleSettledRefresh];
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

- (void)scheduleSettledRefresh {
    if (g_role != S25U_ROLE_SPRINGBOARD || self.settledRefreshPending) {
        return;
    }
    self.settledRefreshPending = YES;
    __weak typeof(self) weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(250 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
                       __strong typeof(weakSelf) strongSelf = weakSelf;
                       if (!strongSelf) {
                           return;
                       }
                       strongSelf.settledRefreshPending = NO;
                       [strongSelf installOrUpdate];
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
        BOOL expandedAperture;
        BOOL nativeClock;
        BOOL coverSheet;
        BOOL islandEnabled;
        double jindoDy;
        double sx;
        double sy;
        double ty;
        double sbDy;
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

    UIApplication *app = [UIApplication sharedApplication];
    NSSet<UIScene *> *allScenes = app ? app.connectedScenes : nil;

    CGRect portraitBounds = CGRectMake(0.0, 0.0,
                                       fmin(bounds.size.width, bounds.size.height),
                                       fmax(bounds.size.width, bounds.size.height));
    s25u_ui_layout_t layout = cached_compute_layout(
        portraitBounds.size.width,
        portraitBounds.size.height,
        scale);

    BOOL foregroundLandscape = detect_foreground_landscape(scene, bounds, self.window);

    if (!layout.valid || !layout.show_island) {
        g_statusbar_portrait_dy = 0.0;
        apply_aperture_windows_state(
            layout.valid ? &layout : NULL, foregroundLandscape, portraitBounds, NULL, NULL, NULL);
        self.pillView.hidden = YES;
        self.leftClockLabel.hidden = YES;
        self.window.hidden = YES;
        return;
    }

    g_statusbar_portrait_dy = (!foregroundLandscape && layout.show_island)
        ? s25u_ui_status_bar_portrait_dy(&layout, g_bootargs)
        : 0.0;

    BOOL nativeClockFound = NO;
    BOOL sawStatusBarWindow = NO;
    BOOL visibleStatusBarWindow = NO;
    BOOL nativeApertureActive = NO;
    BOOL expandedAperture = NO;
    BOOL coverSheetVisible = NO;
    CGFloat apertureLevel = 0.0;
    double leftEarOccupiedMaxX = 0.0;
    UIColor *sampledInk = nil;

    apply_aperture_windows_state(&layout, foregroundLandscape, portraitBounds,
                                 &nativeApertureActive, &apertureLevel, &expandedAperture);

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
                install_statusbar_window_hooks_once([w class]);
                apply_statusbar_window_transform_if_needed(w, foregroundLandscape, &layout);
                if (!foregroundLandscape) {
                    sawStatusBarWindow = YES;
                    if (!w.hidden && w.alpha >= 0.05) {
                        visibleStatusBarWindow = YES;
                        NSUInteger budget = 256;
                        inspect_status_bar_tree(w, w, layout.island_pill.x, &nativeClockFound,
                                                &leftEarOccupiedMaxX, &sampledInk, &budget);
                    }
                }
            }
            if (g_island_enabled && [clsName containsString:@"SystemAperture"] &&
                !is_system_aperture_window(w) && !w.hidden && w.alpha >= 0.05) {
                BOOL winFound = NO;
                BOOL winExpanded = NO;
                scan_system_aperture_window(w, portraitBounds, is_system_aperture_curtain_window(w),
                                            NO, NO, &winFound, &winExpanded, NULL, NULL, NULL, NULL);
                if (winFound) {
                    nativeApertureActive = YES;
                    if (w.windowLevel > apertureLevel) {
                        apertureLevel = w.windowLevel;
                    }
                }
                if (winExpanded) {
                    expandedAperture = YES;
                }
            }
            if ([clsName containsString:@"CoverSheet"] || [clsName containsString:@"LockScreen"]) {
                if (!w.hidden && w.alpha >= 0.05) {
                    coverSheetVisible = YES;
                }
            }
        }
    }

    if (!g_island_enabled) {
        nativeApertureActive = NO;
        expandedAperture = NO;
    }
    BOOL statusBarHidden = (sawStatusBarWindow && !visibleStatusBarWindow);
    bool clockFallbackEnabled = s25u_ui_clock_fallback_enabled(g_bootargs);
    bool showPill = false;
    bool showClock = false;
    s25u_ui_overlay_visibility(layout.show_island,
                               nativeApertureActive ? true : false,
                               nativeClockFound ? true : false,
                               (statusBarHidden || foregroundLandscape) ? true : false,
                               coverSheetVisible ? true : false,
                               clockFallbackEnabled,
                               g_island_enabled,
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
        [self ensureWindowForScene:scene bounds:portraitBounds];
        self.window.frame = portraitBounds;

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
    BOOL bIsland = g_island_enabled ? YES : NO;
    double loggedDy = g_aperture_portrait_dy;
    double loggedSx = g_aperture_transform.valid ? g_aperture_transform.sx : 1.0;
    double loggedSy = g_aperture_transform.valid ? g_aperture_transform.sy : 1.0;
    double loggedTy = g_aperture_transform.valid ? g_aperture_transform.ty : 0.0;
    double loggedSbDy = g_statusbar_portrait_dy;
    if (!s_last_log_state.initialized ||
        s_last_log_state.isLandscape != foregroundLandscape ||
        s_last_log_state.showPill != bShowPill ||
        s_last_log_state.showClock != bShowClock ||
        s_last_log_state.nativeAperture != nativeApertureActive ||
        s_last_log_state.expandedAperture != expandedAperture ||
        s_last_log_state.nativeClock != nativeClockFound ||
        s_last_log_state.coverSheet != coverSheetVisible ||
        s_last_log_state.islandEnabled != bIsland ||
        fabs(s_last_log_state.jindoDy - loggedDy) > 1e-4 ||
        fabs(s_last_log_state.sx - loggedSx) > 0.002 ||
        fabs(s_last_log_state.sy - loggedSy) > 0.002 ||
        fabs(s_last_log_state.ty - loggedTy) > 0.05 ||
        fabs(s_last_log_state.sbDy - loggedSbDy) > 1e-4) {
        s_last_log_state.initialized = YES;
        s_last_log_state.isLandscape = foregroundLandscape;
        s_last_log_state.showPill = bShowPill;
        s_last_log_state.showClock = bShowClock;
        s_last_log_state.nativeAperture = nativeApertureActive;
        s_last_log_state.expandedAperture = expandedAperture;
        s_last_log_state.nativeClock = nativeClockFound;
        s_last_log_state.coverSheet = coverSheetVisible;
        s_last_log_state.islandEnabled = bIsland;
        s_last_log_state.jindoDy = loggedDy;
        s_last_log_state.sx = loggedSx;
        s_last_log_state.sy = loggedSy;
        s_last_log_state.ty = loggedTy;
        s_last_log_state.sbDy = loggedSbDy;
        os_log(OS_LOG_DEFAULT,
               "oneios-s25u-ui: bounds=%.0fx%.0f@%.0fx landscape=%d showPill=%d showClock=%d nativeAperture=%d expanded=%d island=%d nativeTime=%d coverSheet=%d statusHidden=%d jindoDy=%.1f sx=%.3f sy=%.3f ty=%.1f sbDy=%.1f pill=(%.1f,%.1f %.1fx%.1f) safeTop=%.1f corner=%.1f",
               bounds.size.width, bounds.size.height, scale,
               foregroundLandscape ? 1 : 0,
               showPill ? 1 : 0, showClock ? 1 : 0,
               nativeApertureActive ? 1 : 0, expandedAperture ? 1 : 0,
               g_island_enabled ? 1 : 0, nativeClockFound ? 1 : 0,
               coverSheetVisible ? 1 : 0, statusBarHidden ? 1 : 0,
               loggedDy, loggedSx, loggedSy, loggedTy, loggedSbDy,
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

    bool dt_flag = read_dt_u32_nonzero("IODeviceTree:/chosen/xnuhost", "s25u-ui");
    const char *env_flag = getenv("ONEIOS_S25U_UI");
    const char *dyld_insert = getenv("DYLD_INSERT_LIBRARIES");
    if (!s25u_ui_should_activate(g_bootargs, dt_flag, env_flag, dyld_insert)) {
        return;
    }
    g_enabled = YES;

    bool dt_has_island = read_dt_u32_nonzero("IODeviceTree:/product", "island-notch-location");
    g_island_enabled = s25u_ui_island_enabled(g_bootargs, dt_has_island);

    install_uikit_hooks_once();
    os_log(OS_LOG_DEFAULT,
           "oneios-s25u-ui: hooked in %s (role=%d dt=%d env=%d dtIsland=%d island=%d kbdDock=%d sb=%d dl=%d)",
           prog ? prog : "?", (int)g_role, dt_flag ? 1 : 0,
           (env_flag && strcmp(env_flag, "1") == 0) ? 1 : 0,
           dt_has_island ? 1 : 0, g_island_enabled ? 1 : 0,
           g_kbd_dock_hooks_installed ? 1 : 0,
           g_hooked_statusbar_class ? 1 : 0,
           g_dl_hooks_installed ? 1 : 0);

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
                            install_aperture_subview_hooks_once();
                            install_statusbar_window_hooks_once(Nil);
                            install_kbd_dock_hooks_once(YES);
                            OneiOSS25UIslandOverlay *overlay = [OneiOSS25UIslandOverlay sharedOverlay];
                            [overlay scheduleRefresh];
                            if (!overlay.minuteTimer) {
                                [overlay armMinuteTimer];
                            }
                        }];
        }
    } else if (s25u_ui_role_hosts_keyboard_dock(g_role)) {
        NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
        NSOperationQueue *mq = [NSOperationQueue mainQueue];
        NSArray<NSNotificationName> *names = @[
            NSBundleDidLoadNotification,
            UIApplicationDidFinishLaunchingNotification,
            UIApplicationDidBecomeActiveNotification,
            UISceneDidActivateNotification,
            UIWindowDidBecomeVisibleNotification,
        ];
        for (NSNotificationName name in names) {
            [nc addObserverForName:name
                            object:nil
                             queue:mq
                        usingBlock:^(NSNotification *note) {
                            install_kbd_dock_hooks_once(YES);
                            if (g_role == S25U_ROLE_UI_APP) {
                                Class cand = [note.object isKindOfClass:[UIWindow class]]
                                    ? [note.object class]
                                    : Nil;
                                install_statusbar_window_hooks_once(cand);
                                if (cand && g_hooked_statusbar_class &&
                                    [note.object isKindOfClass:g_hooked_statusbar_class]) {
                                    UIWindow *sbWin = (UIWindow *)note.object;
                                    double dy = 0.0;
                                    CGAffineTransform desired = desired_statusbar_transform(sbWin, NULL, &dy);
                                    g_statusbar_portrait_dy = dy;
                                    if ((!sbWin.layer || sbWin.layer.animationKeys.count == 0) &&
                                        is_axis_aligned_transform(sbWin.transform) &&
                                        sbWin.transform.a > 0.5 && sbWin.transform.d > 0.5 &&
                                        !transform_matches(sbWin.transform, desired)) {
                                        g_applying_statusbar_transform = YES;
                                        sbWin.transform = desired;
                                        g_applying_statusbar_transform = NO;
                                    }
                                }
                                if (displaylink_swizzle_enabled()) {
                                    install_displaylink_120hz_hooks_once();
                                }
                            }
                        }];
        }
    }
}
