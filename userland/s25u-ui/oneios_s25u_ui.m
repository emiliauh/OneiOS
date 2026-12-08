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

static SafeAreaIMP g_orig_window_safe_area = NULL;
static CornerRadiusIMP g_orig_screen_corner_radius = NULL;

@interface OneiOSS25UIslandOverlay : NSObject
@property(nonatomic, strong) UIWindow *window;
@property(nonatomic, strong) UIView *pillView;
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

// Shallow bounded scan of SBStatusBarWindow to detect whether SystemStatusUI already renders
// a visible clock in the left ear (`x < island_left_x`) and inspect active status ink color.
static void inspect_status_bar_tree(UIView *view, UIView *rootWin, double islandLeftX,
                                    BOOL *foundClock, UIColor **sampledInk, NSUInteger *budget) {
    if (!view || *budget == 0 || view.hidden || view.alpha < 0.05) {
        return;
    }
    (*budget)--;

    if ([view isKindOfClass:[UILabel class]]) {
        UILabel *lbl = (UILabel *)view;
        NSString *txt = lbl.text;
        CGRect f = [view convertRect:view.bounds toView:rootWin];
        if (txt && txt.length >= 4 && txt.length <= 16 &&
            [txt rangeOfString:@":"].location != NSNotFound &&
            f.origin.x < islandLeftX && f.size.width >= 14.0 && f.size.height >= 8.0) {
            *foundClock = YES;
        }
        if (lbl.textColor && !*sampledInk && f.size.width >= 6.0 && f.size.height >= 6.0) {
            *sampledInk = lbl.textColor;
        }
    } else {
        id txtObj = safe_objc_object_getter(view, "text");
        if ([txtObj isKindOfClass:[NSString class]]) {
            NSString *txt = (NSString *)txtObj;
            CGRect f = [view convertRect:view.bounds toView:rootWin];
            if (txt.length >= 4 && txt.length <= 16 &&
                [txt rangeOfString:@":"].location != NSNotFound &&
                f.origin.x < islandLeftX && f.size.width >= 14.0 && f.size.height >= 8.0) {
                *foundClock = YES;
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
        inspect_status_bar_tree(sub, rootWin, islandLeftX, foundClock, sampledInk, budget);
    }
}

static BOOL layer_has_aperture_pill(CALayer *layer, NSUInteger depth, NSUInteger *budget) {
    if (!layer || *budget == 0 || layer.hidden || layer.opacity < 0.05f || depth > 2) {
        return NO;
    }
    (*budget)--;
    CGRect b = layer.bounds;
    if (b.size.width >= 30.0 && b.size.width <= 460.0 &&
        b.size.height >= 24.0 && b.size.height <= 220.0 &&
        layer.cornerRadius >= 10.0) {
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
        if (layer_has_aperture_pill(sub, depth + 1, budget)) {
            return YES;
        }
    }
    return NO;
}

static BOOL window_has_visible_aperture_pill(UIView *view, NSUInteger *budget) {
    if (!view || *budget == 0 || view.hidden || view.alpha < 0.05) {
        return NO;
    }
    (*budget)--;
    if (layer_has_aperture_pill(view.layer, 0, budget)) {
        return YES;
    }
    for (UIView *sub in view.subviews) {
        if (window_has_visible_aperture_pill(sub, budget)) {
            return YES;
        }
    }
    return NO;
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
    UIWindowScene *fallback = nil;
    for (UIScene *scene in scenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) {
            continue;
        }
        UIWindowScene *ws = (UIWindowScene *)scene;
        if (!fallback) {
            fallback = ws;
        }
        if (ws.activationState == UISceneActivationStateForegroundActive) {
            return ws;
        }
    }
    return fallback;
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
        win.backgroundColor = [UIColor clearColor];
        win.windowLevel = UIWindowLevelStatusBar + 50.0;
        win.clipsToBounds = NO;
        win.hidden = YES;

        UIViewController *root = [[OneiOSS25URootViewController alloc] init];
        root.view.backgroundColor = [UIColor clearColor];
        root.view.userInteractionEnabled = NO;
        win.rootViewController = root;

        UIView *pill = [[UIView alloc] initWithFrame:CGRectZero];
        pill.userInteractionEnabled = NO;
        pill.backgroundColor = [UIColor blackColor];
        pill.layer.masksToBounds = YES;
        pill.layer.borderColor = nil;
        pill.layer.borderWidth = 0.0;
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
    if (UIInterfaceOrientationIsLandscape(effectiveOrient) ||
        UIInterfaceOrientationIsLandscape(sceneOrient) ||
        bounds.size.width > bounds.size.height) {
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
            os_log(OS_LOG_DEFAULT,
                   "oneios-s25u-ui: hidden in landscape bounds=%.0fx%.0f@%.0fx orient=%ld/%ld",
                   bounds.size.width, bounds.size.height, scale,
                   (long)effectiveOrient, (long)sceneOrient);
        }
        return;
    }

    s25u_ui_layout_t layout =
        s25u_ui_compute_layout(bounds.size.width, bounds.size.height, scale, g_bootargs);
    if (!layout.valid || !layout.show_island) {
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
    UIColor *sampledInk = nil;

    if (scene) {
        for (UIWindow *w in scene.windows) {
            if (self.window && w == self.window) {
                continue;
            }
            NSString *clsName = NSStringFromClass([w class]);
            if ([clsName containsString:@"StatusBarWindow"]) {
                sawStatusBarWindow = YES;
                if (!w.hidden && w.alpha >= 0.05) {
                    visibleStatusBarWindow = YES;
                    NSUInteger budget = 256;
                    inspect_status_bar_tree(w, w, layout.island_pill.x, &nativeClockFound, &sampledInk, &budget);
                }
            }
            if ([clsName containsString:@"SystemAperture"]) {
                if (!w.hidden && w.alpha >= 0.05) {
                    NSUInteger budget = 256;
                    if (window_has_visible_aperture_pill(w, &budget)) {
                        nativeApertureActive = YES;
                        apertureLevel = w.windowLevel;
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
    bool showPill = false;
    bool showClock = false;
    s25u_ui_overlay_visibility(layout.show_island,
                               nativeApertureActive ? true : false,
                               nativeClockFound ? true : false,
                               statusBarHidden ? true : false,
                               coverSheetVisible ? true : false,
                               &showPill,
                               &showClock);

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
            CGRect pillFrame = CGRectMake(layout.island_pill.x, layout.island_pill.y,
                                          layout.island_pill.w, layout.island_pill.h);
            self.pillView.frame = pillFrame;
            self.pillView.layer.cornerRadius = layout.island_corner_radius;
            if (@available(iOS 13.0, *)) {
                self.pillView.layer.cornerCurve = kCACornerCurveContinuous;
            }
            self.pillView.layer.borderColor = nil;
            self.pillView.layer.borderWidth = 0.0;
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
            self.leftClockLabel.frame = CGRectMake(layout.left_ear.x,
                                                   layout.ear_center_y - 11.0,
                                                   layout.left_ear.w,
                                                   22.0);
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
        s_last_log_state.coverSheet != coverSheetVisible) {
        s_last_log_state.initialized = YES;
        s_last_log_state.isLandscape = NO;
        s_last_log_state.showPill = bShowPill;
        s_last_log_state.showClock = bShowClock;
        s_last_log_state.nativeAperture = nativeApertureActive;
        s_last_log_state.nativeClock = nativeClockFound;
        s_last_log_state.coverSheet = coverSheetVisible;
        os_log(OS_LOG_DEFAULT,
               "oneios-s25u-ui: bounds=%.0fx%.0f@%.0fx showPill=%d showClock=%d nativeAperture=%d nativeTime=%d coverSheet=%d statusHidden=%d pill=(%.1f,%.1f %.1fx%.1f) safeTop=%.1f corner=%.1f",
               bounds.size.width, bounds.size.height, scale,
               showPill ? 1 : 0, showClock ? 1 : 0,
               nativeApertureActive ? 1 : 0, nativeClockFound ? 1 : 0,
               coverSheetVisible ? 1 : 0, statusBarHidden ? 1 : 0,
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
        NSArray<NSNotificationName> *names = @[
            UIApplicationDidFinishLaunchingNotification,
            UIApplicationDidBecomeActiveNotification,
            UIApplicationSignificantTimeChangeNotification,
            UISceneDidActivateNotification,
            UISceneWillEnterForegroundNotification,
            UIWindowDidBecomeVisibleNotification,
            UIWindowDidBecomeHiddenNotification,
            UIDeviceOrientationDidChangeNotification,
            NSSystemClockDidChangeNotification,
        ];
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
