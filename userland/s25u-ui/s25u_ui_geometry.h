// SPDX-License-Identifier: MIT
// Pure-C display cutout, Dynamic Island, status bar, and safe-area geometry for
// Galaxy S25 Ultra (SM-S938, QHD+ 1440x3120@120 = 480x1040 pt @3x, corner-radius 19 pt).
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

typedef enum s25u_process_role {
    S25U_ROLE_NONE = 0,
    S25U_ROLE_SPRINGBOARD = 1,
    S25U_ROLE_UI_APP = 2,
} s25u_process_role_t;

typedef struct s25u_ui_layout {
    bool valid;
    bool show_island;
    double screen_w;
    double screen_h;
    double scale;
    double corner_radius;
    double status_bar_height;
    double ear_center_y;
    s25u_rect_t punch_hole;
    s25u_rect_t island_pill;
    double island_corner_radius;
    s25u_rect_t left_ear;
    s25u_rect_t right_ear;
    s25u_edge_insets_t safe_area;
} s25u_ui_layout_t;

// Returns true iff kern.bootargs explicitly opts in with `oneios-s25u-ui=1`
// and does not disable it with `oneios-s25u-ui=0`. Safe no-op on S24 Ultra.
bool s25u_ui_bootarg_enabled(const char *bootargs);

// Returns true iff kern.bootargs explicitly opts out (`oneios-s25u-ui=0`).
bool s25u_ui_bootarg_disabled(const char *bootargs);

// Returns true iff any explicit activation signal is present (bootarg `oneios-s25u-ui=1`,
// DT `/chosen/xnuhost/s25u-ui == 1`, `ONEIOS_S25U_UI=1`, or `DYLD_INSERT_LIBRARIES`
// naming `liboneios-s25u-ui.dylib`) and `oneios-s25u-ui=0` is not set.
bool s25u_ui_should_activate(const char *bootargs, bool dt_flag, const char *env_flag, const char *dyld_insert);

// Identifies the current guest process role so SpringBoard-only UI overlays
// (Dynamic Island pill window, ZStack/SystemAperture hooks) never run inside apps.
s25u_process_role_t s25u_ui_process_role(const char *progname);

// Parses an optional `oneios-s25u-ui-pill=WxH@Y` bootarg override; returns true
// when valid positive bounds are supplied.
bool s25u_ui_parse_pill_override(const char *bootargs, double *width, double *height, double *top_y);

// Computes S25 Ultra island, ear, corner, and safe-area geometry in @3x UIKit points
// for the given screen dimensions (`screen_w`, `screen_h`, `scale`). Supports
// native QHD+ portrait (480x1040 @3x), FHD+ portrait fallback (360x780 @3x),
// and landscape orientation.
s25u_ui_layout_t s25u_ui_compute_layout(double screen_w, double screen_h, double scale, const char *bootargs);

// Strips trailing whitespace (ASCII space/tab/CR/LF, UTF-8 NBSP `\xC2\xA0`,
// and UTF-8 U+202F narrow no-break space `\xE2\x80\xAF`) and any trailing AM/PM
// marker (plus preceding whitespace) into `out`. Always NUL-terminates when
// `out != NULL && out_cap > 0`.
void s25u_ui_strip_ampm(const char *in, char *out, size_t out_cap);

// Computes overlay pill and fallback left-ear clock visibility:
// - `*show_pill = show_island && !native_aperture` (never duplicate SBSystemAperture)
// - `*show_clock = show_island && !native_clock && !status_bar_hidden && !cover_sheet_visible`
// Guards NULL output pointers safely.
void s25u_ui_overlay_visibility(bool show_island,
                                bool native_aperture,
                                bool native_clock,
                                bool status_bar_hidden,
                                bool cover_sheet_visible,
                                bool *show_pill,
                                bool *show_clock);

#ifdef __cplusplus
}
#endif

#endif
