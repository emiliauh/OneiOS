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
    `scene.interfaceOrientation`, or `bounds.size.width > bounds.size.height` indicates landscape.
  - Suppresses duplication (`s25u_ui_overlay_visibility`): scans `scene.windows` for `SystemAperture`, `StatusBarWindow`,
    and `CoverSheet`/`LockScreen` windows. When Apple's native `SBSystemAperture` Dynamic Island pill is active, the
    fallback pill stays hidden (`!native_aperture`); when `SystemStatusUI` omits the left-ear clock, the fallback
    SF Semibold tabular clock (centered at `y = 26.5 pt` in the `153 pt` QHD+ left ear) renders only if the status bar
    is visible and Cover Sheet / Lock Screen is not active (`!native_clock && !status_bar_hidden && !cover_sheet_visible`).
    When neither fallback pill nor fallback clock is needed, `self.window.hidden = YES` draws zero pixels while keeping
    `UIWindow.safeAreaInsets` and `UIScreen._displayCornerRadius` active.
  - When shown as a fallback, the `126 x 37 pt` (`cornerRadius = 18.5 pt`, `continuous` curve) capsule at
    `x = 177.0..303.0 pt`, `y = 8.0..45.0 pt` has no rim (`borderWidth = 0.0`, `borderColor = nil`), and `s25u_ui_strip_ampm`
    strips trailing ASCII spaces, UTF-8 NBSP (`\xC2\xA0`), UTF-8 U+202F narrow no-break space (`\xE2\x80\xAF`), and
    AM/PM markers (`"9:50\u202FPM"` -> `"9:50"`).
  - Logs via `os_log` (`oneios-s25u-ui: ...`) once initially and whenever `(isLandscape, showPill, showClock, nativeAperture, nativeTime, coverSheet)` transitions.
  - Defensively clamps full-screen `UIWindow.safeAreaInsets` (`top >= 54.0 pt`, `bottom >= 26.0 pt` in QHD+ portrait;
    `left/right >= 46.0 pt`, `bottom >= 21.0 pt` in landscape) and `UIScreen._displayCornerRadius` (`19.0 pt` QHD+ /
    `14.0 pt` FHD+ when missing/44/62 fallback) after verifying method type encodings.
  - `oneios-s25u-ui-pill=WxH@Y` allows runtime pill tuning, clamped so the physical punch-hole stays covered.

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
