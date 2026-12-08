# Galaxy S25 Ultra UI & Dynamic Island Hook (`liboneios-s25u-ui.dylib`)

Guest `arm64e` Objective-C/C dylib for Galaxy S25 Ultra (`SM-S938*`) running iOS 27 on QHD+ `1440x3120@120`
(`480x1040 pt @3x`, `corner-radius = 19 pt`) or FHD+ fallback (`1080x2340`, `360x780 pt @3x`, `corner-radius = 14 pt`).

## Purpose

- **Zero-bootarg gate & S24 Ultra safety:** Active only inside `SpringBoard` and selected UIKit processes (`Preferences`,
  `WidgetRenderer_Default`, `MobileSafari`, `Camera`) when enabled via `/chosen/xnuhost` `s25u-ui` (`u32 == 1` via
  `0124`/loader), `DYLD_INSERT_LIBRARIES` containing `liboneios-s25u-ui.dylib`, `ONEIOS_S25U_UI=1`, or `kern.bootargs`
  `oneios-s25u-ui=1` (and always disabled by `oneios-s25u-ui=0`). Unrecognized screen geometries (`440x956` iPhone 17
  Pro Max, S24 Ultra without opt-in) remain untouched.
- **Physical punch-hole & Dynamic Island alignment:** Measured from S25 Ultra `dumpsys display` (`insets.top = 96 px` =
  `32.0 pt @3x`, `boundingRect = Rect(695, 0 - 747, 96)` at QHD+) and physical camera ring captures (`~21-23 pt` dia
  centered at `(240.0, ~22.0) pt`, `y ≈ 11..34 pt`):
  - Portrait-locked (`OneiOSS25URootViewController` returns `UIInterfaceOrientationMaskPortrait` and `shouldAutorotate = NO`);
    `installOrUpdate` immediately hides the pill, clock, and overlay window whenever `scene.effectiveGeometry.interfaceOrientation`,
    `scene.interfaceOrientation`, `[UIApplication sharedApplication]` `activeInterfaceOrientation`, any active/visible
    foreground non-aperture scene or window (`bounds.size.width > bounds.size.height` / landscape interface orientation),
    or `bounds.size.width > bounds.size.height` indicates landscape, and observes
    `UIApplicationWillChangeStatusBarOrientationNotification` / `UIApplicationDidChangeStatusBarOrientationNotification`
    in addition to scene/window/device notifications so landscape apps hide the portrait capsule immediately.
  - Multi-scene aware: `activeMainWindowScene` iterates `connectedScenes`, skipping `SystemAperture`/`systemAperture`
    scenes and preferring the scene owning `SBStatusBarWindow`, while `installOrUpdate` inspects windows across all
    `connectedScenes` (`SBStatusBarWindow`, `SBSystemApertureWindow`, `SBSystemApertureCurtain`, `CoverSheet`/`LockScreen`).
  - Covers the top physical punch hole under Apple's native Dynamic Island: in portrait (`jindo_dy`: `7.5 pt` at QHD+
    `width >= 420 pt`, `6.0 pt` at FHD+ `< 420 pt`, overridable via `oneios-s25u-ui-jindo-dy=<0..12>`, `0.0` in
    landscape via `s25u_ui_jindo_portrait_dy`), `apply_aperture_windows_state` translates `SBSystemApertureWindow`
    upward by `-jindo_dy` and hooks both `-[SBSystemApertureWindow setTransform:]` and
    `-[SBSystemApertureWindow layoutSubviews]` (installed strictly on concrete `SBSystemApertureWindow`, never
    `UIWindow`) so SpringBoard resets cannot restore `CGAffineTransformIdentity` in portrait and layout passes retain
    smooth capsule rounding (no polling; restores identity in landscape).
  - Rounds native Jindo / SystemAperture curtain rectangles and hides the curtain in landscape:
    `is_system_aperture_curtain_window` detects `SBSystemApertureCurtainWindowScene` / `Super High Level` curtain
    windows and sets `alpha = 0.0` in landscape (`1.0` in portrait) so no black rectangle floats over landscape apps.
    `round_system_aperture_window` walks up to depth `12` (`budget = 2048`) across visible `UIView`s, `CALayer`
    sublayers, `layer.mask`, and `CAShapeLayer` paths, matching centered pill bounds via `s25u_ui_is_island_rect`,
    applying `s25u_ui_pill_corner_radius` (`kCACornerCurveCircular` + `masksToBounds`/`clipsToBounds` or rounded-rect
    `CGPath`), reporting `nativeApertureActive` accurately, and emitting a one-time capped (`<= 16`) `aperture-node`
    `os_log` summary per unique `(curtain, cls, width, height)`.
  - Suppresses duplication and clock overlap (`s25u_ui_clock_fallback_enabled`, `s25u_ui_overlay_visibility`,
    `s25u_ui_fallback_clock_rect`): hides the fallback pill whenever Apple's native `SBSystemAperture` Dynamic Island
    pill is active (`!native_aperture`); disables the fallback left-ear clock **by default** (`showClock=0`, opt-in via
    `oneios-s25u-ui-clock=1`) so SpringBoard's overlay never draws a second clock over foreground apps' native status
    bars, and even when opted in hides it whenever `SystemStatusUI` renders native time, Cover Sheet / Lock Screen is
    active, an expanded aperture pill is present, or fewer than `46 pt` remain beside left-ear items (`CARRIER`). When
    neither fallback pill nor fallback clock is needed, `self.window.hidden = YES` draws zero pixels while keeping
    `UIWindow.safeAreaInsets` and `UIScreen._displayCornerRadius` active.
  - When shown as a fallback, the `120 x 34 pt` (`cornerRadius = 17.0 pt`) capsule at
    `x = 180.0..300.0 pt`, `y = 8.0..42.0 pt` (covering the `11..34 pt` punch hole with `3 pt` top / `8 pt` bottom margin)
    is rendered into a transparent `UIImageView` (`opaque = NO`, `layer.contentsFormat = kCAContentsFormatRGBA8Uint`)
    via an explicit 32-bit RGBA `CGBitmapContextCreate` (`kCGImageAlphaPremultipliedLast | kCGBitmapByteOrder32Big`)
    + `CGPathCreateWithRoundedRect` filled with near-black `(0.01, 0.01, 0.01, 1.0)` (`#030303`) whenever
    `(w, h, scale)` changes so CoreAnimation/Metal keeps full 4-channel RGBA8888 alpha for anti-aliased semicircular
    end-caps without dropping into an un-rounded 1-channel/XR10 path, and
    `s25u_ui_strip_ampm` strips trailing ASCII spaces, UTF-8 NBSP (`\xC2\xA0`), UTF-8 U+202F narrow no-break space
    (`\xE2\x80\xAF`), and AM/PM markers (`"9:50\u202FPM"` -> `"9:50"`).
  - Logs via `os_log` (`oneios-s25u-ui: ...`) once initially and whenever `(isLandscape, showPill, showClock, nativeAperture, nativeTime, coverSheet)` transitions.
  - Defensively clamps full-screen `UIWindow.safeAreaInsets` (`top >= 51.0 pt`, `bottom >= 26.0 pt` in QHD+ portrait;
    `left/right >= 46.0 pt`, `bottom >= 21.0 pt` in landscape) and `UIScreen._displayCornerRadius` (`19.0 pt` QHD+ /
    `14.0 pt` FHD+ when missing/44/62 fallback) after verifying method type encodings.
  - `oneios-s25u-ui-pill=WxH@Y`, `oneios-s25u-ui-jindo-dy=<0..12>`, and `oneios-s25u-ui-clock=1` allow runtime tuning.

## Build & Test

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
