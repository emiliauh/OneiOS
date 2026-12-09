// SPDX-License-Identifier: MIT
#include "s25u_ui_geometry.h"

#include <ctype.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

static bool find_bootarg_token(const char *bootargs, const char *key, const char **value_out, size_t *len_out) {
    if (!bootargs || !key) {
        return false;
    }
    size_t key_len = strlen(key);
    const char *p = bootargs;
    const char *last_val = NULL;
    size_t last_len = 0;
    bool found = false;

    while (*p) {
        while (*p && isspace((unsigned char)*p)) {
            p++;
        }
        if (!*p) {
            break;
        }
        const char *tok = p;
        while (*p && !isspace((unsigned char)*p)) {
            p++;
        }
        size_t tok_len = (size_t)(p - tok);
        if (tok_len > key_len && strncmp(tok, key, key_len) == 0 && tok[key_len] == '=') {
            last_val = tok + key_len + 1;
            last_len = tok_len - key_len - 1;
            found = true;
        }
    }
    if (found) {
        if (value_out) {
            *value_out = last_val;
        }
        if (len_out) {
            *len_out = last_len;
        }
    }
    return found;
}

bool s25u_ui_bootarg_enabled(const char *bootargs) {
    const char *val = NULL;
    size_t len = 0;
    if (!find_bootarg_token(bootargs, "oneios-s25u-ui", &val, &len)) {
        return false;
    }
    return len == 1 && val[0] == '1';
}

bool s25u_ui_bootarg_disabled(const char *bootargs) {
    const char *val = NULL;
    size_t len = 0;
    if (!find_bootarg_token(bootargs, "oneios-s25u-ui", &val, &len)) {
        return false;
    }
    return len == 1 && val[0] == '0';
}

bool s25u_ui_clock_fallback_enabled(const char *bootargs) {
    const char *val = NULL;
    size_t len = 0;
    if (!find_bootarg_token(bootargs, "oneios-s25u-ui-clock", &val, &len)) {
        return false;
    }
    return len == 1 && val[0] == '1';
}

bool s25u_ui_should_activate(const char *bootargs, bool dt_flag, const char *env_flag, const char *dyld_insert) {
    if (s25u_ui_bootarg_disabled(bootargs)) {
        return false;
    }
    if (s25u_ui_bootarg_enabled(bootargs) || dt_flag) {
        return true;
    }
    if (env_flag && strcmp(env_flag, "1") == 0) {
        return true;
    }
    if (dyld_insert && strstr(dyld_insert, "liboneios-s25u-ui.dylib") != NULL) {
        return true;
    }
    return false;
}

bool s25u_ui_island_enabled(const char *bootargs, bool dt_has_island) {
    const char *val = NULL;
    size_t len = 0;
    if (find_bootarg_token(bootargs, "oneios-s25u-ui-island", &val, &len) && len == 1) {
        if (val[0] == '0') {
            return false;
        }
        if (val[0] == '1') {
            return true;
        }
    }
    return dt_has_island;
}

s25u_process_role_t s25u_ui_process_role(const char *progname) {
    if (!progname || !*progname) {
        return S25U_ROLE_NONE;
    }
    if (strcmp(progname, "SpringBoard") == 0) {
        return S25U_ROLE_SPRINGBOARD;
    }
    if (strcmp(progname, "InputUI") == 0) {
        return S25U_ROLE_INPUTUI;
    }
    if (strcmp(progname, "Preferences") == 0 ||
        strcmp(progname, "WidgetRenderer_Default") == 0 ||
        strcmp(progname, "MobileSafari") == 0 ||
        strcmp(progname, "Camera") == 0 ||
        strcmp(progname, "MobileSMS") == 0 ||
        strcmp(progname, "Maps") == 0 ||
        strcmp(progname, "MobilePhone") == 0 ||
        strcmp(progname, "MobileSlideShow") == 0 ||
        strcmp(progname, "FTMInternal") == 0) {
        return S25U_ROLE_UI_APP;
    }
    return S25U_ROLE_NONE;
}

bool s25u_ui_role_hosts_keyboard_dock(s25u_process_role_t role) {
    return role == S25U_ROLE_SPRINGBOARD || role == S25U_ROLE_UI_APP || role == S25U_ROLE_INPUTUI;
}

bool s25u_ui_parse_pill_override(const char *bootargs, double *width, double *height, double *top_y) {
    const char *val = NULL;
    size_t len = 0;
    if (!find_bootarg_token(bootargs, "oneios-s25u-ui-pill", &val, &len) || len == 0 || len >= 64) {
        return false;
    }
    char buf[64];
    memcpy(buf, val, len);
    buf[len] = '\0';

    char *end = NULL;
    double w = strtod(buf, &end);
    if (!end || (*end != 'x' && *end != 'X') || !isfinite(w) || w < 60.0 || w > 280.0) {
        return false;
    }
    double h = strtod(end + 1, &end);
    if (!end || *end != '@' || !isfinite(h) || h < 20.0 || h > 80.0) {
        return false;
    }
    double y = strtod(end + 1, &end);
    if (!end || *end != '\0' || !isfinite(y) || y < 0.0 || y > 40.0) {
        return false;
    }
    if (width) {
        *width = w;
    }
    if (height) {
        *height = h;
    }
    if (top_y) {
        *top_y = y;
    }
    return true;
}

static bool parse_double_token(const char *bootargs,
                               const char *key,
                               double min_val,
                               double max_val,
                               double *val_out) {
    const char *val = NULL;
    size_t len = 0;
    if (!find_bootarg_token(bootargs, key, &val, &len) || len == 0 || len >= 64) {
        return false;
    }
    char buf[64];
    memcpy(buf, val, len);
    buf[len] = '\0';

    char *end = NULL;
    double v = strtod(buf, &end);
    if (!end || end == buf || *end != '\0' || !isfinite(v) || v < min_val || v > max_val) {
        return false;
    }
    if (v == 0.0) {
        v = 0.0;
    }
    if (val_out) {
        *val_out = v;
    }
    return true;
}

static bool parse_jindo_dy_token(const char *bootargs, const char *key, double *dy_out) {
    return parse_double_token(bootargs, key, 0.0, 12.0, dy_out);
}

bool s25u_ui_parse_jindo_dy_override(const char *bootargs, double *dy_out) {
    return parse_jindo_dy_token(bootargs, "oneios-s25u-ui-jindo-dy", dy_out);
}

double s25u_ui_jindo_portrait_dy(double screen_w, double screen_h, const char *bootargs) {
    if (!isfinite(screen_w) || !isfinite(screen_h) || screen_w <= 0.0 || screen_h <= 0.0 || screen_w > screen_h) {
        return 0.0;
    }
    double ov = 0.0;
    if (parse_jindo_dy_token(bootargs, "oneios-s25u-jindo-dy", &ov) ||
        s25u_ui_parse_jindo_dy_override(bootargs, &ov)) {
        return ov;
    }
    if (screen_w >= 460.0) {
        return 9.5;
    }
    if (screen_w >= 420.0) {
        return 10.0;
    }
    return 8.0;
}

double s25u_ui_jindo_dy_for_pill(double pill_y,
                                 double pill_h,
                                 const s25u_ui_layout_t *layout,
                                 const char *bootargs) {
    if (!layout || !layout->valid || !layout->show_island) {
        return 0.0;
    }
    if (!isfinite(pill_y) || !isfinite(pill_h) || pill_y <= 0.0 || pill_h <= 0.0) {
        return 0.0;
    }
    double ov = 0.0;
    if (parse_jindo_dy_token(bootargs, "oneios-s25u-jindo-dy", &ov) ||
        parse_jindo_dy_token(bootargs, "oneios-s25u-ui-jindo-dy", &ov)) {
        return ov;
    }
    double short_pt = fmin(layout->screen_w, layout->screen_h);
    double target_y = 3.0;
    double min_top = 3.0;
    if (short_pt >= 460.0) {
        target_y = 4.5;
        min_top = 3.5;
    } else if (short_pt >= 420.0) {
        target_y = 4.0;
        min_top = 3.5;
    }
    double dy = pill_y - target_y;
    double max_dy = fmax(0.0, pill_y - min_top);
    if (dy < 0.0) {
        dy = 0.0;
    }
    if (dy > max_dy) {
        dy = max_dy;
    }
    return dy;
}

s25u_aperture_transform_t s25u_ui_aperture_transform_for_pill(double pill_y,
                                                               double pill_w,
                                                               double pill_h,
                                                               double win_h,
                                                               const s25u_ui_layout_t *layout,
                                                               const char *bootargs) {
    s25u_aperture_transform_t out = {1.0, 1.0, 0.0, false};
    if (!layout || !layout->valid) {
        return out;
    }
    if (!layout->show_island) {
        out.valid = true;
        return out;
    }
    if (!isfinite(pill_y) || !isfinite(pill_w) || !isfinite(pill_h) || !isfinite(win_h) ||
        pill_w <= 0.0 || pill_h <= 0.0 || win_h <= 0.0) {
        return out;
    }

    // Snap minor spring-bounce jitter near nominal idle (14.0, 36.67) to eliminate 10.0->9.3->10.0 chatter.
    if (fabs(pill_y - 14.0) <= 1.5 && fabs(pill_h - 36.67) <= 2.0) {
        pill_y = 14.0;
        pill_h = 36.67;
    }

    double short_pt = fmin(layout->screen_w, layout->screen_h);
    double target_top = 3.0;
    double target_bot = 48.0;
    double max_compact_w = 212.0;
    if (short_pt >= 460.0) {
        target_top = 4.5;
        target_bot = 50.67;
        max_compact_w = 278.0;
    } else if (short_pt >= 420.0) {
        target_top = 4.0;
        target_bot = 50.67;
        max_compact_w = 256.0;
    }

    double bot_ov = 0.0;
    bool has_bot_ov = parse_double_token(bootargs, "oneios-s25u-jindo-bot", 38.0, 56.0, &bot_ov);
    if (has_bot_ov) {
        target_bot = bot_ov;
    }

    double dy_ov = 0.0;
    if (parse_jindo_dy_token(bootargs, "oneios-s25u-jindo-dy", &dy_ov) ||
        parse_jindo_dy_token(bootargs, "oneios-s25u-ui-jindo-dy", &dy_ov)) {
        if (!has_bot_ov) {
            out.ty = (dy_ov == 0.0) ? 0.0 : -dy_ov;
            out.valid = true;
            return out;
        }
        target_top = fmax(0.0, pill_y - dy_ov);
    }

    if (pill_h > 44.0) {
        out.sx = 1.0;
        out.sy = 1.0;
        out.ty = fmin(0.0, target_top - pill_y);
        if (out.ty == 0.0) {
            out.ty = 0.0;
        }
        out.valid = true;
        return out;
    }

    double sy = (target_bot - target_top) / pill_h;
    double sx = (s25u_ui_is_idle_aperture_size(pill_w, pill_h) || pill_w <= 132.0)
                    ? sy
                    : fmin(sy, max_compact_w / pill_w);
    double cy = win_h * 0.5;
    double ty = (target_top - pill_y) + (sy - 1.0) * (cy - pill_y);

    out.sx = sx;
    out.sy = sy;
    out.ty = (ty == 0.0) ? 0.0 : ty;
    out.valid = true;
    return out;
}

double s25u_ui_status_bar_portrait_dy(const s25u_ui_layout_t *layout, const char *bootargs) {
    if (!layout || !layout->valid || !layout->show_island) {
        return 0.0;
    }
    double ov = 0.0;
    if (parse_double_token(bootargs, "oneios-s25u-sb-dy", 0.0, 10.0, &ov)) {
        return ov;
    }
    double short_pt = fmin(layout->screen_w, layout->screen_h);
    if (short_pt >= 460.0) {
        return 4.5;
    }
    if (short_pt >= 420.0) {
        return 5.0;
    }
    return 3.5;
}

s25u_edge_insets_t s25u_ui_dock_insets(const s25u_ui_layout_t *layout) {
    s25u_edge_insets_t insets = {0.0, 0.0, 0.0, 0.0};
    if (!layout || !layout->valid) {
        return insets;
    }
    if (!layout->show_island) {
        insets.left = fmax(0.0, layout->safe_area.left);
        insets.right = fmax(0.0, layout->safe_area.right);
        insets.bottom = fmax(0.0, layout->safe_area.bottom);
        return insets;
    }
    double horiz = fmax(20.0, ceil(layout->corner_radius) + 4.0);
    insets.left = horiz;
    insets.right = horiz;
    insets.bottom = fmax(0.0, layout->safe_area.bottom);
    return insets;
}

s25u_rect_t s25u_ui_clamp_rect_with_insets(s25u_rect_t item,
                                           double container_w,
                                           double container_h,
                                           s25u_edge_insets_t insets) {
    if (!isfinite(item.x) || !isfinite(item.y) || !isfinite(item.w) || !isfinite(item.h) ||
        !isfinite(container_w) || !isfinite(container_h) ||
        container_w <= 0.0 || container_h <= 0.0 || item.w <= 0.0 || item.h <= 0.0) {
        return item;
    }
    double left_inset = isfinite(insets.left) ? fmax(0.0, insets.left) : 0.0;
    double right_inset = isfinite(insets.right) ? fmax(0.0, insets.right) : 0.0;
    double bottom_inset = isfinite(insets.bottom) ? fmax(0.0, insets.bottom) : 0.0;

    double min_x = left_inset;
    double max_x = container_w - right_inset - item.w;
    if (max_x >= min_x) {
        if (item.x < min_x) {
            item.x = min_x;
        } else if (item.x > max_x) {
            item.x = max_x;
        }
    }
    double max_y = fmax(0.0, container_h - bottom_inset - item.h);
    if (item.y > max_y) {
        item.y = max_y;
    }
    if (item.y < 0.0) {
        item.y = 0.0;
    }
    return item;
}

s25u_rect_t s25u_ui_adjust_dock_item_for_glyph(s25u_rect_t item,
                                               s25u_rect_t glyph_in_item,
                                               double container_w,
                                               double container_h,
                                               s25u_edge_insets_t insets) {
    if (!isfinite(item.x) || !isfinite(item.y) || !isfinite(item.w) || !isfinite(item.h) ||
        !isfinite(container_w) || !isfinite(container_h) ||
        container_w <= 0.0 || container_h <= 0.0 || item.w <= 0.0 || item.h <= 0.0) {
        return item;
    }
    if (!isfinite(glyph_in_item.x) || !isfinite(glyph_in_item.y) ||
        !isfinite(glyph_in_item.w) || !isfinite(glyph_in_item.h) ||
        glyph_in_item.w <= 0.0 || glyph_in_item.h <= 0.0) {
        return s25u_ui_clamp_rect_with_insets(item, container_w, container_h, insets);
    }

    double left_inset = isfinite(insets.left) ? fmax(0.0, insets.left) : 0.0;
    double right_inset = isfinite(insets.right) ? fmax(0.0, insets.right) : 0.0;
    double bottom_inset = isfinite(insets.bottom) ? fmax(0.0, insets.bottom) : 0.0;

    double min_gx = left_inset;
    double max_gx = container_w - right_inset;
    double gx = item.x + glyph_in_item.x;
    double gmax_x = gx + glyph_in_item.w;
    if (max_gx - min_gx >= glyph_in_item.w) {
        if (gx < min_gx) {
            item.x += (min_gx - gx);
        } else if (gmax_x > max_gx) {
            item.x -= (gmax_x - max_gx);
        }
    }

    double min_gy = 0.0;
    double max_gy = container_h - bottom_inset;
    double gy = item.y + glyph_in_item.y;
    double gmax_y = gy + glyph_in_item.h;
    if (max_gy - min_gy >= glyph_in_item.h) {
        if (gy < min_gy) {
            item.y += (min_gy - gy);
        } else if (gmax_y > max_gy) {
            item.y -= (gmax_y - max_gy);
        }
    } else if (gy < min_gy) {
        item.y += (min_gy - gy);
    }

    return item;
}

s25u_rect_t s25u_ui_clamp_dock_item_frame(s25u_rect_t item,
                                          double container_w,
                                          double container_h,
                                          const s25u_ui_layout_t *layout) {
    if (!layout || !layout->valid) {
        return item;
    }
    return s25u_ui_clamp_rect_with_insets(item, container_w, container_h, s25u_ui_dock_insets(layout));
}

bool s25u_ui_is_island_rect(double x, double y, double w, double h, double screen_w, double screen_h) {
    if (!isfinite(x) || !isfinite(y) || !isfinite(w) || !isfinite(h) ||
        !isfinite(screen_w) || !isfinite(screen_h)) {
        return false;
    }
    if (screen_w < 300.0 || screen_h < 300.0) {
        return false;
    }
    if (w < 30.0 || w > 440.0 || h < 20.0 || h > 220.0) {
        return false;
    }
    if (y < -20.0 || y > 100.0) {
        return false;
    }
    double center_x = x + w * 0.5;
    double screen_center_x = screen_w * 0.5;
    return fabs(center_x - screen_center_x) <= screen_w * 0.25;
}

bool s25u_ui_is_idle_aperture_size(double w, double h) {
    if (!isfinite(w) || !isfinite(h) || w <= 0.0 || h <= 0.0) {
        return false;
    }
    return w <= 132.0 && h <= 42.0;
}

double s25u_ui_pill_corner_radius(double w, double h) {
    if (!isfinite(w) || !isfinite(h) || w <= 0.0 || h <= 0.0) {
        return 0.0;
    }
    return fmin(fmin(w, h) * 0.5, 44.0);
}

s25u_ui_layout_t s25u_ui_compute_layout(double screen_w, double screen_h, double scale, const char *bootargs) {
    s25u_ui_layout_t out;
    memset(&out, 0, sizeof(out));

    if (!isfinite(screen_w) || !isfinite(screen_h) || !isfinite(scale) ||
        screen_w < 300.0 || screen_h < 300.0 || scale <= 0.0) {
        return out;
    }

    out.screen_w = screen_w;
    out.screen_h = screen_h;
    out.scale = scale;

    bool portrait = screen_h >= screen_w;
    double short_pt = portrait ? screen_w : screen_h;
    double long_pt = portrait ? screen_h : screen_w;

    // Recognize S25 Ultra QHD+ (480x1040 @3x), iPhone 17 Pro Max DPI (1320x2860 -> 440x953.33
    // or 1320x2868 -> 440x956 @3x), or FHD+ fallback (360x780 @3x) within tiny rounding slack.
    bool is_qhd = fabs(short_pt - 480.0) <= 2.0 && fabs(long_pt - 1040.0) <= 2.0;
    bool is_pm = fabs(short_pt - 440.0) <= 2.0 &&
                 (fabs(long_pt - 953.333333) <= 2.5 || fabs(long_pt - 956.0) <= 2.0);
    bool is_fhd = fabs(short_pt - 360.0) <= 2.0 && fabs(long_pt - 780.0) <= 2.0;
    if (!is_qhd && !is_pm && !is_fhd) {
        return out;
    }

    out.valid = true;
    // Physical corner radii: 56 px @ QHD+ (19 pt), 11/12 scaled @ 440 pt (17.5 pt), 42 px @ FHD+ (14 pt).
    out.corner_radius = is_qhd ? 19.0 : (is_pm ? 17.5 : 14.0);
    out.ppi = is_qhd ? 500.0 : (is_pm ? 460.0 : 376.0);
    out.points_per_inch = out.ppi / scale;
    out.native_points_per_mm = out.ppi / 25.4 / scale;

    if (!portrait) {
        // Landscape: punch hole sits on the horizontal bezel edge rather than top status bar.
        double cutout_side = is_qhd ? 46.0 : (is_pm ? 42.0 : 34.0);
        out.show_island = false;
        out.status_bar_height = 24.0;
        out.ear_center_y = 12.0;
        out.safe_area.top = 0.0;
        out.safe_area.bottom = 21.0;
        out.safe_area.left = cutout_side;
        out.safe_area.right = cutout_side;
        return out;
    }

    // Physical S25U front camera punch-hole + black ring geometry:
    // QHD+ (480x1040 pt): dia ~23 pt, centered at x = 240.0 pt, y = 6.7..29.7 pt (DisplayCutout bottom = 32 pt / 96 px).
    // 1320x2860/2868 @3x (440 pt wide): exact 11/12x ratio -> dia ~21.08 pt, x = 220.0 pt, y = 6.14..27.23 pt (DisplayCutout = 29.33 pt / 88 px).
    // FHD+ (360x780 pt): proportional 0.75x ratio -> dia ~17.25 pt, x = 180.0 pt, y = 5.03..22.28 pt (DisplayCutout = 24 pt / 72 px).
    double ratio = is_qhd ? 1.0 : (is_pm ? (440.0 / 480.0) : 0.75);
    double hole_dia = 23.0 * ratio;
    double hole_top = 6.7 * ratio;
    out.punch_hole.x = (screen_w - hole_dia) * 0.5;
    out.punch_hole.y = hole_top;
    out.punch_hole.w = hole_dia;
    out.punch_hole.h = hole_dia;

    // Default compact iPhone Dynamic Island enclosing the punch-hole cleanly:
    // QHD+: 120x34 pt at y = 4.5..38.5 pt (2.2 pt margin above 6.7 pt hole, 8.8 pt margin below 29.7 pt ring).
    // 440 pt: 120x34 pt at y = 4.0..38.0 pt (2.14 pt margin above 6.14 pt hole, 10.78 pt below 27.23 pt ring).
    // FHD+: 112x32 pt at y = 3.0..35.0 pt (2.03 pt above, 12.73 pt below).
    double pill_w = is_qhd ? 120.0 : (is_pm ? 120.0 : 112.0);
    double pill_h = is_qhd ? 34.0 : (is_pm ? 34.0 : 32.0);
    double pill_y = is_qhd ? 4.5 : (is_pm ? 4.0 : 3.0);

    double ov_w = 0.0, ov_h = 0.0, ov_y = 0.0;
    if (s25u_ui_parse_pill_override(bootargs, &ov_w, &ov_h, &ov_y)) {
        pill_w = ov_w;
        pill_h = ov_h;
        pill_y = ov_y;
    }

    // Never allow pill horizontally narrower than hole + 10 pt or vertically failing to cover hole top/bottom.
    if (pill_w < hole_dia + 12.0) {
        pill_w = hole_dia + 12.0;
    }
    if (pill_w > screen_w - 160.0) {
        pill_w = screen_w - 160.0;
    }
    if (pill_y > hole_top - 2.0) {
        pill_y = hole_top >= 2.0 ? (hole_top - 2.0) : 0.0;
    }
    double hole_bot = hole_top + hole_dia;
    if (pill_y + pill_h < hole_bot + 4.0) {
        pill_h = (hole_bot + 4.0) - pill_y;
    }

    out.show_island = true;
    out.island_pill.x = (screen_w - pill_w) * 0.5;
    out.island_pill.y = pill_y;
    out.island_pill.w = pill_w;
    out.island_pill.h = pill_h;
    out.island_corner_radius = pill_h * 0.5;

    out.ear_center_y = pill_y + pill_h * 0.5;
    double min_sb = is_qhd ? 51.0 : (is_pm ? 50.0 : 46.0);
    out.status_bar_height = fmax(min_sb, pill_y + pill_h + (is_qhd ? 9.0 : (is_pm ? 8.5 : 8.0)));

    double side_margin = is_qhd ? 16.0 : (is_pm ? 15.0 : 12.0);
    double island_gap = is_qhd ? 8.0 : (is_pm ? 7.0 : 6.0);
    double ear_h = pill_h;

    out.left_ear.x = side_margin;
    out.left_ear.y = pill_y;
    out.left_ear.w = out.island_pill.x - side_margin - island_gap;
    out.left_ear.h = ear_h;

    out.right_ear.x = out.island_pill.x + out.island_pill.w + island_gap;
    out.right_ear.y = pill_y;
    out.right_ear.w = (screen_w - side_margin) - out.right_ear.x;
    out.right_ear.h = ear_h;

    out.safe_area.top = out.status_bar_height;
    out.safe_area.bottom = is_qhd ? 26.0 : (is_pm ? 24.0 : 22.0);
    out.safe_area.left = 0.0;
    out.safe_area.right = 0.0;
    out.jindo_dy = s25u_ui_jindo_portrait_dy(screen_w, screen_h, bootargs);

    return out;
}

static size_t trailing_ws_bytes(const char *s, size_t len) {
    if (!s || len == 0) {
        return 0;
    }
    unsigned char last = (unsigned char)s[len - 1];
    if (last == ' ' || last == '\t' || last == '\r' || last == '\n') {
        return 1;
    }
    if (len >= 2 && (unsigned char)s[len - 2] == 0xC2 && last == 0xA0) {
        return 2;
    }
    if (len >= 3 && (unsigned char)s[len - 3] == 0xE2 &&
        (unsigned char)s[len - 2] == 0x80 && last == 0xAF) {
        return 3;
    }
    return 0;
}

static size_t strip_trailing_ws_len(const char *s, size_t len) {
    size_t ws = 0;
    while ((ws = trailing_ws_bytes(s, len)) > 0) {
        len -= ws;
    }
    return len;
}

void s25u_ui_strip_ampm(const char *in, char *out, size_t out_cap) {
    if (!out || out_cap == 0) {
        return;
    }
    if (!in) {
        out[0] = '\0';
        return;
    }

    size_t len = strip_trailing_ws_len(in, strlen(in));

    size_t marker_len = 0;
    if (len >= 4) {
        unsigned char c0 = (unsigned char)tolower((unsigned char)in[len - 4]);
        unsigned char c1 = (unsigned char)in[len - 3];
        unsigned char c2 = (unsigned char)tolower((unsigned char)in[len - 2]);
        unsigned char c3 = (unsigned char)in[len - 1];
        if ((c0 == 'a' || c0 == 'p') && c1 == '.' && c2 == 'm' && c3 == '.') {
            marker_len = 4;
        }
    }
    if (marker_len == 0 && len >= 2) {
        unsigned char c0 = (unsigned char)tolower((unsigned char)in[len - 2]);
        unsigned char c1 = (unsigned char)tolower((unsigned char)in[len - 1]);
        if ((c0 == 'a' || c0 == 'p') && c1 == 'm') {
            marker_len = 2;
        }
    }
    if (marker_len > 0) {
        size_t prefix_len = len - marker_len;
        if (prefix_len == 0 ||
            trailing_ws_bytes(in, prefix_len) > 0 ||
            isdigit((unsigned char)in[prefix_len - 1])) {
            len = strip_trailing_ws_len(in, prefix_len);
        }
    }

    size_t copy_len = len < (out_cap - 1) ? len : (out_cap - 1);
    if (copy_len > 0) {
        memmove(out, in, copy_len);
    }
    out[copy_len] = '\0';
}

void s25u_ui_overlay_visibility(bool show_island,
                                bool native_aperture,
                                bool native_clock,
                                bool status_bar_hidden,
                                bool cover_sheet_visible,
                                bool enable_fallback_clock,
                                bool enable_island,
                                bool *show_pill,
                                bool *show_clock) {
    if (show_pill) {
        *show_pill = enable_island && show_island && !native_aperture;
    }
    if (show_clock) {
        *show_clock = enable_fallback_clock && show_island &&
                      !native_clock && !status_bar_hidden && !cover_sheet_visible;
    }
}

bool s25u_ui_fallback_clock_rect(const s25u_ui_layout_t *layout,
                                 double occupied_max_x,
                                 s25u_rect_t *rect_out) {
    if (!layout || !layout->valid || !layout->show_island || !rect_out) {
        return false;
    }
    double ear_right = layout->left_ear.x + layout->left_ear.w;
    double min_x = layout->left_ear.x;
    if (isfinite(occupied_max_x) && occupied_max_x > 0.0) {
        min_x = fmax(min_x, occupied_max_x + 6.0);
    }
    double avail_w = ear_right - min_x;
    if (!isfinite(avail_w) || avail_w < 46.0) {
        return false;
    }
    rect_out->x = min_x;
    rect_out->y = layout->ear_center_y - 11.0;
    rect_out->w = avail_w;
    rect_out->h = 22.0;
    return true;
}
