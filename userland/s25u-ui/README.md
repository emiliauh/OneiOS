# Galaxy S25 Ultra UI & Dynamic Island Hook (`liboneios-s25u-ui.dylib`)

Guest `arm64e` Objective-C/C dylib for Galaxy S25 Ultra (`SM-S938*`) running iOS 27 on native iPhone 17 Pro Max DPI
`1320x2860@120` (`440x953.33 pt @3x`, `corner-radius = 17.5 pt`, hardware-scaled cleanly to the `1440x3120` panel),
`1320x2868@120` (`440x956 pt @3x`), native QHD+ `1440x3120@120` (`480x1040 pt @3x`, `corner-radius = 19 pt`), or FHD+
fallback (`1080x2340`, `360x780 pt @3x`, `corner-radius = 14 pt`).

## Purpose

- **Zero-bootarg gate & S24 Ultra safety:** Active only inside `SpringBoard`, `InputUI` (keyboard host), and selected
  UIKit processes (`Preferences`, `WidgetRenderer_Default`, `MobileSafari`, `Camera`, `MobileSMS`, `Maps`, `MobilePhone`)
  when enabled via `/chosen/xnuhost` `s25u-ui` (`u32 == 1` via `0124`/`0128`/loader), `DYLD_INSERT_LIBRARIES` containing
  `liboneios-s25u-ui.dylib`, `ONEIOS_S25U_UI=1`, or `kern.bootargs` `oneios-s25u-ui=1` (and always disabled by
  `oneios-s25u-ui=0`). Unrecognized screen geometries (`390x844`, `430x932`, S24 Ultra without opt-in) remain untouched.
  - **Dynamic Island DT auto-detect & kill switch (`s25u_ui_island_enabled`):** Reads `IODeviceTree:/product`
    `island-notch-location` (`dt_has_island`), overridable via `oneios-s25u-ui-island=0|1`. When
    `island-notch-location=off` (property omitted from `/product`) or `oneios-s25u-ui-island=0`, no fallback black pill
    is drawn and native `SBSystemApertureWindow`s stay hidden (`alpha = 0.0`) while `corner-radius` (`19 pt` / `14 pt`)
    and `safeAreaInsets` (`safeTop = 51.0 pt`) stay active.
- **Physical punch-hole & Dynamic Island alignment:** Measured from S25 Ultra `dumpsys display` (`insets.top = 96 px` =
  `32.0 pt @3x` at QHD+ / `88 px` = `29.33 pt @3x` at `1320x2860`, `boundingRect = Rect(695, 0 - 747, 96)` at QHD+) and
  Boot 11A camera captures (`~21-23 pt` dia centered at `x = 240.0 pt`, `y ≈ 6.7..29.7 pt` QHD+ / `6.14..27.23 pt` at
  `440 pt`):
  - Portrait-locked at the physical top-center camera punch hole (`OneiOSS25URootViewController` returns
    `UIInterfaceOrientationMaskPortrait` and `shouldAutorotate = NO`); `installOrUpdate` detects foreground landscape via
    `scene.effectiveGeometry.interfaceOrientation`, `scene.interfaceOrientation`, `[UIApplication sharedApplication]`
    `activeInterfaceOrientation`, any active/visible foreground non-aperture scene or window, or
    `bounds.size.width > bounds.size.height`, and keeps `OneiOSS25UIslandOverlay` (`portraitBounds`) and native
    `SBSystemApertureWindow` visible **in all orientations** (suppressing only the portrait left-ear fallback clock in
    landscape while rotating apps). Observes `UIApplicationWillChangeStatusBarOrientationNotification` /
    `UIApplicationDidChangeStatusBarOrientationNotification` in addition to scene/window/device notifications so
    orientation changes react immediately.
  - Multi-scene aware: `activeMainWindowScene` iterates `connectedScenes`, skipping `SystemAperture`/`systemAperture`
    scenes and preferring the scene owning `SBStatusBarWindow`, while `installOrUpdate` inspects windows across all
    `connectedScenes` (`SBStatusBarWindow`, `SBSystemApertureWindow`, `SBSystemApertureCurtain`, `CoverSheet`/`LockScreen`).
  - Covers the top physical punch hole under Apple's native Dynamic Island in **both portrait and landscape**, whether
    idle or expanded into a Live Activity pill (such as an active Call pill): in portrait, `s25u_ui_jindo_dy_for_pill`
    measures the live `SBSystemApertureContainerView` (or Curtain/backdrop capsule) `pill_y` and targets `y = 4.0 pt` at
    `440 pt` (`1320x2860`, `jindoDy = 10.0 pt` at `pill_y = 14.0 pt`), `4.5 pt` at QHD+ (`>= 460 pt`, `jindoDy = 9.5 pt`),
    and `3.0 pt` at FHD+ (`< 420 pt`, `jindoDy = 8.0 pt`, clamped to `[0, pill_y - min_top]`, overridable via
    `oneios-s25u-jindo-dy=<0..12>` or `oneios-s25u-ui-jindo-dy=<0..12>`, and `0.0` in landscape);
    `apply_aperture_windows_state` translates portrait-coordinate `SBSystemApertureWindow`s (`win.bounds.size.width <=
    win.bounds.size.height`) upward by `-jindo_dy` (with a `0.05 pt` transform tolerance to prevent layout chatter) and
    hooks `-[SBSystemApertureWindow setTransform:]`, `-[SBSystemApertureWindow setAlpha:]` (with
    `g_applying_aperture_alpha` re-entrancy guard + `g_desired_aperture_alpha`), and
    `-[SBSystemApertureWindow layoutSubviews]` (all installed strictly on concrete `SBSystemApertureWindow`, never
    `UIWindow`).
  - **Zero cyan corners & Dynamic Island subview masking (Boot 11A phone-verified):**
    `install_aperture_subview_hooks_once` hooks `layoutSubviews` on concrete `SBSystemApertureContainerView`,
    `_SBAdaptiveKeyLineBackdropView`, `_SBSystemApertureMagiciansCurtainView`, `_UILumaTrackingBackdropView`, and
    `_SBSystemApertureContentBorderView` (keeping both `Jindo Super High Level Window` and `Jindo Window` visible at
    `alpha = 1.0` when `g_island_enabled` is true). Gain-map overlays (`_SBGainMapView`, `_SBSystemApertureGainMapView`)
    are hidden (`hidden = YES`, `alpha = 0.0`, `layer.hidden = YES`), `_SBAdaptiveKeyLineBackdropView` is hidden in
    landscape, and `_SBAdaptiveKeyLineBackdropView` / `_UILumaTrackingBackdropView` receive persistent circular
    `CAShapeLayer` capsule masks (`apply_capsule_mask_to_layer`) alongside `kCACornerCurveCircular` rounding so square
    cyan backdrop corners never bleed around the capsule.
  - **Keyboard dock clamping & screen DPI fallback in `SpringBoard`, UI apps, and `InputUI` (`s25u_ui_role_hosts_keyboard_dock`, `s25u_ui_dock_insets`, `s25u_ui_adjust_dock_item_for_glyph`):**
    Because `gop-display` omits `dot-pitch`, `UIScreen._nativePointsPerMillimeter` and `UIScreen._pointsPerInch`
    otherwise return `0.0`, collapsing `UIKeyboardDockView`'s mm-based button frames to `(0, 42, 0, 0)` and half-clipping
    the portrait Emoji glyph at `x = 0`. `liboneios-s25u-ui.dylib` hooks `-[UIScreen _nativePointsPerMillimeter]` and
    `-[UIScreen _pointsPerInch]` when `orig <= 0.1` / `<= 1.0` (`460 ppi` / `6.0367 pt/mm` at `440 pt`, `500 ppi` /
    `6.5617 pt/mm` at QHD+, `376 ppi` / `4.9344 pt/mm` at FHD+). `UIKeyboardDockView`'s `safeAreaInsets` and
    `layoutSubviews` are hooked across all keyboard-hosting roles (`SpringBoard`, `S25U_ROLE_UI_APP`, and `InputUI`,
    both at init and lazily on `NSBundleDidLoadNotification` / app/scene/window notifications). `clamp_dock_item_view`
    skips `UIKeyboardModeSwitcherView`, forces child glyph layout, and uses `s25u_ui_adjust_dock_item_for_glyph` to
    nudge only the rendered glyph inside safe dock insets (`18/19/16 pt` horizontal, `24/26/22 pt` bottom in portrait;
    `42/46/34 pt` horizontal, `21 pt` bottom in landscape) without outer-clamping touch-padded button frames (falling
    back to outer clamping only when no positive glyph rect is present).
  - Suppresses duplication and clock overlap (`s25u_ui_clock_fallback_enabled`, `s25u_ui_overlay_visibility`,
    `s25u_ui_fallback_clock_rect`): hides the fallback pill whenever Dynamic Island is disabled (`!enable_island`) or
    Apple's native `SBSystemAperture` Dynamic Island pill is active (`!native_aperture`); disables the fallback left-ear
    clock **by default** (`showClock=0`, opt-in via
    `oneios-s25u-ui-clock=1`) so SpringBoard's overlay never draws a second clock over foreground apps' native status
    bars, and even when opted in hides it whenever `SystemStatusUI` renders native time, Cover Sheet / Lock Screen is
    active, an expanded aperture pill is present, or fewer than `46 pt` remain beside left-ear items (`CARRIER`). When
    neither fallback pill nor fallback clock is needed, `self.window.hidden = YES` draws zero pixels while keeping
    `UIWindow.safeAreaInsets` and `UIScreen._displayCornerRadius` active.
  - When shown as a fallback, the `120 x 34 pt` (`cornerRadius = 17.0 pt`) capsule at
    `y = 4.0..38.0 pt` (`440 pt`) / `y = 4.5..38.5 pt` (`QHD+`) (enclosing the physical punch hole with `>= 2 pt` top /
    `>= 8.8 pt` bottom margin)
    is rendered into a transparent `UIImageView` (`opaque = NO`, `layer.contentsFormat = kCAContentsFormatRGBA8Uint`)
    via an explicit 32-bit RGBA `CGBitmapContextCreate` (`kCGImageAlphaPremultipliedLast | kCGBitmapByteOrder32Big`)
    + `CGPathCreateWithRoundedRect` filled with near-black `(0.01, 0.01, 0.01, 1.0)` (`#030303`) whenever
    `(w, h, scale)` changes so CoreAnimation/Metal keeps full 4-channel RGBA8888 alpha for anti-aliased semicircular
    end-caps without dropping into an un-rounded 1-channel/XR10 path, and
    `s25u_ui_strip_ampm` strips trailing ASCII spaces, UTF-8 NBSP (`\xC2\xA0`), UTF-8 U+202F narrow no-break space
    (`\xE2\x80\xAF`), and AM/PM markers (`"9:50\u202FPM"` -> `"9:50"`).
  - Logs via `os_log` (`oneios-s25u-ui: ...`) once initially and whenever `(isLandscape, showPill, showClock, nativeAperture, expandedAperture, nativeTime, coverSheet, islandEnabled, jindoDy)` transitions.
  - Defensively clamps full-screen `UIWindow.safeAreaInsets` (`top >= 50.0 pt`, `bottom >= 24.0 pt` at `1320x2860`/`440x953`;
    `top >= 51.0 pt`, `bottom >= 26.0 pt` at QHD+ `480x1040`; `left/right >= 42.0 pt` / `46.0 pt` and `bottom >= 21.0 pt`
    in landscape), `UIScreen._displayCornerRadius` (`17.5 pt` at `440x953` / `19.0 pt` at QHD+ / `14.0 pt` at FHD+
    when missing/19/44/62 fallback), and `UIScreen._nativePointsPerMillimeter` / `UIScreen._pointsPerInch` after
    verifying method type encodings.
  - `oneios-s25u-ui-island=0|1`, `oneios-s25u-ui-pill=WxH@Y`, `oneios-s25u-ui-jindo-dy=<0..12>`, and
    `oneios-s25u-ui-clock=1` allow runtime tuning.

## Build, Test & Verification Status

- **Boots 10–15 phone-booted on `SM-S938U` (`v0.1.68-s25u.15`, `1b87f6b2`, `1348.6 s`, `0` panics):**
  verified `1320x2860 @3x 120Hz` (`440x953.3 pt`, `safeTop=50.0`, `corner=17.5`), `s25u_ui_jindo_dy_for_pill`
  (`target_y = 4.0 pt`, `jindoDy = 10.0 pt`) eliminating top-edge camera cutout bleed across both idle white
  backgrounds (Settings, Safari) and expanded green `0:00` Call pills, deferred animation-safe `SBSystemApertureWindow`
  transforms (`0` `SpringBoard` freezes), gain-map hiding + `CAShapeLayer` capsule masks with `0` cyan corners
  (`78 fps` WebGL2 Aquarium), and `UIScreen._nativePointsPerMillimeter` (`6.0367 pt/mm`, `460 ppi`) +
  `UIScreen._pointsPerInch` + glyph-only dock clamping unclipping portrait Safari Emoji icons (`clamped=0`).

Host C geometry tests (runs under CI `*/tests/host.sh`) + macOS `arm64e` dylib compile & sign:

```sh
userland/s25u-ui/tests/host.sh
```

Standalone signed guest dylib build (`out/userland/s25u-ui/liboneios-s25u-ui.dylib` + `cdhashes.txt`):

```sh
userland/s25u-ui/build.sh
```

The output installs in the guest as `/System/Library/Extensions/liboneios-s25u-ui.dylib` (`addons/liboneios-s25u-ui.dylib`
in an `NGPUADD2` sidecar) and relies on the kernel `0124`-style `DYLD_INSERT_LIBRARIES` gate + owner-trust CDHash.
