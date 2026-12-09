// SPDX-License-Identifier: MIT
// Pure-C display cutout, Dynamic Island, status bar, and safe-area geometry for
// Galaxy S25 Ultra (SM-S938, QHD+ 1440x3120@120 = 480x1040 pt @3x, scaled Pro Max DPI
// 1320x2860@120 = 440x953.33 pt @3x / 1320x2868 = 440x956 pt @3x, and FHD+ 360x780 pt @3x).
#ifndef ONEIOS_S25U_UI_GEOMETRY_H
#define ONEIOS_S25U_UI_GEOMETRY_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct s25u_rect {
    double x;
    double y;
    double w;
    double h;
} s25u_rect_t;

typedef struct s25u_edge_insets {
    double top;
    double left;
    double bottom;
    double right;
} s25u_edge_insets_t;

typedef struct s25u_aperture_transform {
    double sx;
    double sy;
    double ty;
    bool valid;
} s25u_aperture_transform_t;

typedef enum s25u_process_role {
    S25U_ROLE_NONE = 0,
    S25U_ROLE_SPRINGBOARD = 1,
    S25U_ROLE_UI_APP = 2,
    S25U_ROLE_INPUTUI = 3,
} s25u_process_role_t;

typedef struct s25u_ui_layout {
    bool valid;
    bool show_island;
    double screen_w;
    double screen_h;
    double scale;
    double corner_radius;
    double ppi;
    double points_per_inch;
    double native_points_per_mm;
    double status_bar_height;
    double ear_center_y;
    s25u_rect_t punch_hole;
    s25u_rect_t island_pill;
    double island_corner_radius;
    s25u_rect_t left_ear;
    s25u_rect_t right_ear;
    s25u_edge_insets_t safe_area;
    double jindo_dy;
} s25u_ui_layout_t;

// Returns true iff kern.bootargs explicitly opts in with `oneios-s25u-ui=1`
// and does not disable it with `oneios-s25u-ui=0`. Safe no-op on S24 Ultra.
bool s25u_ui_bootarg_enabled(const char *bootargs);

// Returns true iff kern.bootargs explicitly opts out (`oneios-s25u-ui=0`).
bool s25u_ui_bootarg_disabled(const char *bootargs);

// Returns true iff kern.bootargs explicitly opts into the fallback left-ear clock
// (`oneios-s25u-ui-clock=1`). False by default so SpringBoard's overlay never
// draws a second clock over a foreground app's native status-bar clock.
bool s25u_ui_clock_fallback_enabled(const char *bootargs);

// Returns true iff any explicit activation signal is present (bootarg `oneios-s25u-ui=1`,
// DT `/chosen/xnuhost/s25u-ui == 1`, `ONEIOS_S25U_UI=1`, or `DYLD_INSERT_LIBRARIES`
// naming `liboneios-s25u-ui.dylib`) and `oneios-s25u-ui=0` is not set.
bool s25u_ui_should_activate(const char *bootargs, bool dt_flag, const char *env_flag, const char *dyld_insert);

// Returns false if `oneios-s25u-ui-island=0` is in `bootargs`, true if
// `oneios-s25u-ui-island=1` is in `bootargs`, otherwise `dt_has_island`
// (from DT `/product/island-notch-location`).
bool s25u_ui_island_enabled(const char *bootargs, bool dt_has_island);

// Identifies the current guest process role so SpringBoard-only UI overlays
// (Dynamic Island pill window, ZStack/SystemAperture hooks) never run inside apps.
s25u_process_role_t s25u_ui_process_role(const char *progname);

// Returns true iff `role` can host an in-process or remote UIKeyboardDockView
// (`SpringBoard`, `S25U_ROLE_UI_APP` such as `MobileSafari`/`Preferences`, or `InputUI`).
bool s25u_ui_role_hosts_keyboard_dock(s25u_process_role_t role);

// Parses an optional `oneios-s25u-ui-pill=WxH@Y` bootarg override; returns true
// when valid positive bounds are supplied.
bool s25u_ui_parse_pill_override(const char *bootargs, double *width, double *height, double *top_y);

// Parses an optional `oneios-s25u-ui-jindo-dy=<0..12>` bootarg override (portrait upward
// translation in UIKit points for SBSystemApertureWindow). Returns true when valid.
bool s25u_ui_parse_jindo_dy_override(const char *bootargs, double *dy_out);

// Computes the default upward vertical shift in UIKit points (>= 0.0, applied as -dy)
// for SBSystemApertureWindow when no live container rect is available yet:
// 0.0 when landscape bounds (width > height) or invalid, otherwise 9.5 pt for QHD+ (>= 460 pt),
// 10.0 pt for Pro Max DPI (>= 420 pt), or 8.0 pt for FHD+ (< 420 pt),
// overridable via `oneios-s25u-jindo-dy=<0..12>` or `oneios-s25u-ui-jindo-dy=<0..12>`.
double s25u_ui_jindo_portrait_dy(double screen_w, double screen_h, const char *bootargs);

// Computes the upward vertical shift in UIKit points (>= 0.0, applied as -dy) for a measured
// idle or expanded Dynamic Island pill at `pill_y` (height `pill_h`). Honors explicit
// `oneios-s25u-jindo-dy=<0..12>` (or `oneios-s25u-ui-jindo-dy=<0..12>`). Otherwise targets
// top y = 4.0 pt on 440 pt Pro Max DPI, 4.5 pt on QHD+, and 3.0 pt on FHD+ so the pill
// completely encloses S25U's physical top punch-hole with margin above and below, clamped to
// [0.0, max(0.0, pill_y - min_top)] (min_top = 3.0 pt FHD+, 3.5 pt otherwise; 0.0 in landscape).
double s25u_ui_jindo_dy_for_pill(double pill_y,
                                 double pill_h,
                                 const s25u_ui_layout_t *layout,
                                 const char *bootargs);

// Computes the center-pivot UIWindow transform (`CGAffineTransformMake(sx, 0, 0, sy, 0, ty)`)
// for a measured Dynamic Island pill (`pill_y`, `pill_w`, `pill_h` inside a window of height
// `win_h`):
// - Portrait idle / compact pills enlarge uniformly in Y (and uniformly in X when idle, or
//   capped at `max_compact_w` when wide) so the capsule encloses the punch-hole at `y = 4.0..50.67 pt`
//   (`440 pt`), `4.5..50.67 pt` (`480 pt`), or `3.0..48.0 pt` (`360 pt`).
// - Tall expanded Live Activities (`pill_h > 44.0`) keep `sx = 1.0, sy = 1.0` with pure upward
//   translation `ty = fmin(0.0, target_top - pill_y)`.
// - Landscape (`!layout->show_island`) returns identity `{1.0, 1.0, 0.0, true}`.
// - Optional bootarg overrides: `oneios-s25u-jindo-bot=<38..56>` and `oneios-s25u-jindo-dy=<0..12>`.
s25u_aperture_transform_t s25u_ui_aperture_transform_for_pill(double pill_y,
                                                               double pill_w,
                                                               double pill_h,
                                                               double win_h,
                                                               const s25u_ui_layout_t *layout,
                                                               const char *bootargs);

// Returns the upward portrait status-bar translation in UIKit points (>= 0.0, applied as -dy)
// to center the clock & right-ear icons vertically with the enlarged Dynamic Island (`5.0 pt` at
// `440 pt`, `4.5 pt` at `480 pt`, `3.5 pt` at `360 pt`, `0.0` in landscape; overridable via
// `oneios-s25u-sb-dy=<0..10>`).
double s25u_ui_status_bar_portrait_dy(const s25u_ui_layout_t *layout, const char *bootargs);

// Returns the safe-area edge insets enforced on UIKeyboardDockView and its left/right dock
// buttons (Emoji/Globe and Dictation/Mic) in both portrait and landscape:
// - Landscape (!show_island): {0, safe_area.left, safe_area.bottom, safe_area.right}
// - Portrait (show_island): {0, max(16, ceil(corner_radius)), safe_area.bottom, max(16, ceil(corner_radius))}
//   (19/18/16 pt horizontal so left Emoji and right Dictation clear the bottom bezel corners).
s25u_edge_insets_t s25u_ui_dock_insets(const s25u_ui_layout_t *layout);

// Clamps a rectangle (`item` in `container_w x container_h`) inside explicit edge `insets`.
s25u_rect_t s25u_ui_clamp_rect_with_insets(s25u_rect_t item,
                                           double container_w,
                                           double container_h,
                                           s25u_edge_insets_t insets);

// Adjusts `item` so its rendered glyph (`glyph_in_item`) stays inside `insets.left`,
// `container_w - insets.right`, `0.0` (top), and `container_h - insets.bottom` without
// clamping the outer touch-padded `item` frame when `glyph_in_item` has positive dimensions.
// Falls back to `s25u_ui_clamp_rect_with_insets` when `glyph_in_item` is empty/non-positive.
s25u_rect_t s25u_ui_adjust_dock_item_for_glyph(s25u_rect_t item,
                                               s25u_rect_t glyph_in_item,
                                               double container_w,
                                               double container_h,
                                               s25u_edge_insets_t insets);

// Clamps a keyboard dock item frame (`item` in `container_w x container_h`) inside
// `s25u_ui_dock_insets(layout)` for both portrait and landscape layouts.
s25u_rect_t s25u_ui_clamp_dock_item_frame(s25u_rect_t item,
                                          double container_w,
                                          double container_h,
                                          const s25u_ui_layout_t *layout);

// Returns true iff all inputs are finite, screen_w >= 300 && screen_h >= 300,
// 30 <= w <= 440, 20 <= h <= 220, -20 <= y <= 100, and horizontal center (x + w * 0.5)
// is within screen_w * 0.25 of screen_w * 0.5 (excludes full-screen containers and off-center icons).
bool s25u_ui_is_island_rect(double x, double y, double w, double h, double screen_w, double screen_h);

// Returns true iff (w, h) are finite positive dimensions fitting the idle Dynamic Island
// pill (w <= 132.0 && h <= 42.0), distinguishing idle pills (e.g. 125.3 x 36.7 pt) from
// expanded Live Activities or alerts.
bool s25u_ui_is_idle_aperture_size(double w, double h);

// Returns the Dynamic Island pill corner radius in UIKit points: min(min(w, h) * 0.5, 44.0)
// (18.33 pt semicircle capsule for 125.33 x 36.67 idle pill, <= 44 pt for tall expanded cards).
double s25u_ui_pill_corner_radius(double w, double h);

// Computes S25 Ultra island, ear, corner, and safe-area geometry in @3x UIKit points
// for the given screen dimensions (`screen_w`, `screen_h`, `scale`). Supports
// native QHD+ portrait (480x1040 @3x), iPhone 17 Pro Max DPI (440x953.33 / 440x956 @3x),
// FHD+ portrait fallback (360x780 @3x), and landscape orientation.
s25u_ui_layout_t s25u_ui_compute_layout(double screen_w, double screen_h, double scale, const char *bootargs);

// Strips trailing whitespace (ASCII space/tab/CR/LF, UTF-8 NBSP `\xC2\xA0`,
// and UTF-8 U+202F narrow no-break space `\xE2\x80\xAF`) and any trailing AM/PM
// marker (plus preceding whitespace) into `out`. Always NUL-terminates when
// `out != NULL && out_cap > 0`.
void s25u_ui_strip_ampm(const char *in, char *out, size_t out_cap);

// Computes overlay pill and fallback left-ear clock visibility:
// - `*show_pill = enable_island && show_island && !native_aperture` (never duplicate SBSystemAperture)
// - `*show_clock = enable_fallback_clock && show_island && !native_clock && !status_bar_hidden && !cover_sheet_visible`
// Guards NULL output pointers safely.
void s25u_ui_overlay_visibility(bool show_island,
                                bool native_aperture,
                                bool native_clock,
                                bool status_bar_hidden,
                                bool cover_sheet_visible,
                                bool enable_fallback_clock,
                                bool enable_island,
                                bool *show_pill,
                                bool *show_clock);

// Computes a non-overlapping fallback left-ear clock frame inside `layout->left_ear`, given
// the right edge (`occupied_max_x`, <= 0.0 if clear) of any visible left-ear status item
// (e.g. `CARRIER`). Returns false when fewer than 46 pt remain so the clock stays hidden.
bool s25u_ui_fallback_clock_rect(const s25u_ui_layout_t *layout,
                                 double occupied_max_x,
                                 s25u_rect_t *rect_out);

#ifdef __cplusplus
}
#endif

#endif
