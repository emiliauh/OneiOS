// SPDX-License-Identifier: MIT
#include "s25u_ui_geometry.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int approx(double a, double b) {
    return fabs(a - b) <= 1e-6;
}

static void test_bootarg_gates(void) {
    assert(!s25u_ui_bootarg_enabled(NULL));
    assert(!s25u_ui_bootarg_enabled(""));
    assert(!s25u_ui_bootarg_enabled("oneios-hid-buttons-builtin=1"));
    assert(!s25u_ui_bootarg_enabled("oneios-s25u-ui=0"));
    assert(!s25u_ui_bootarg_enabled("foooneios-s25u-ui=1"));
    assert(!s25u_ui_bootarg_enabled("oneios-s25u-ui=12"));
    assert(s25u_ui_bootarg_enabled("oneios-s25u-ui=1"));
    assert(s25u_ui_bootarg_enabled("console=tty0 oneios-s25u-ui=1 oneios-gpu-role=1"));
    // Last token wins if overridden in boot-args.
    assert(!s25u_ui_bootarg_enabled("oneios-s25u-ui=1 oneios-s25u-ui=0"));
    assert(s25u_ui_bootarg_enabled("oneios-s25u-ui=0 oneios-s25u-ui=1"));

    // Zero-bootarg activation paths (DT flag, env, DYLD_INSERT_LIBRARIES), with =0 emergency kill switch.
    assert(!s25u_ui_should_activate("", false, NULL, NULL));
    assert(s25u_ui_should_activate("", true, NULL, NULL));
    assert(s25u_ui_should_activate("", false, "1", NULL));
    assert(s25u_ui_should_activate("", false, NULL, "/System/Library/Extensions/liboneios-s25u-ui.dylib"));
    assert(!s25u_ui_should_activate("oneios-s25u-ui=0", true, "1",
                                    "/System/Library/Extensions/liboneios-s25u-ui.dylib"));

    // Fallback left-ear clock is OFF by default and requires explicit `oneios-s25u-ui-clock=1`.
    assert(!s25u_ui_clock_fallback_enabled(NULL));
    assert(!s25u_ui_clock_fallback_enabled(""));
    assert(!s25u_ui_clock_fallback_enabled("oneios-s25u-ui=1"));
    assert(!s25u_ui_clock_fallback_enabled("oneios-s25u-ui-clock=0"));
    assert(!s25u_ui_clock_fallback_enabled("foooneios-s25u-ui-clock=1"));
    assert(!s25u_ui_clock_fallback_enabled("oneios-s25u-ui-clock=12"));
    assert(s25u_ui_clock_fallback_enabled("oneios-s25u-ui-clock=1"));
    assert(s25u_ui_clock_fallback_enabled("console=tty0 oneios-s25u-ui-clock=1"));
    assert(!s25u_ui_clock_fallback_enabled("oneios-s25u-ui-clock=1 oneios-s25u-ui-clock=0"));
    assert(s25u_ui_clock_fallback_enabled("oneios-s25u-ui-clock=0 oneios-s25u-ui-clock=1"));

    // Dynamic Island enablement follows DT /product/island-notch-location unless overridden
    // via `oneios-s25u-ui-island=0|1` (last token wins).
    assert(!s25u_ui_island_enabled(NULL, false));
    assert(s25u_ui_island_enabled(NULL, true));
    assert(!s25u_ui_island_enabled("", false));
    assert(s25u_ui_island_enabled("", true));
    assert(!s25u_ui_island_enabled("oneios-s25u-ui-island=0", true));
    assert(!s25u_ui_island_enabled("console=tty0 oneios-s25u-ui=1 oneios-s25u-ui-island=0", true));
    assert(s25u_ui_island_enabled("oneios-s25u-ui-island=1", false));
    assert(!s25u_ui_island_enabled("oneios-s25u-ui-island=1 oneios-s25u-ui-island=0", true));
    assert(s25u_ui_island_enabled("oneios-s25u-ui-island=0 oneios-s25u-ui-island=1", false));
    assert(s25u_ui_island_enabled("foooneios-s25u-ui-island=0", true));
    assert(s25u_ui_island_enabled("oneios-s25u-ui-island=12", true));
    assert(!s25u_ui_island_enabled("oneios-s25u-ui-island=off", false));
}

static void test_process_roles(void) {
    assert(s25u_ui_process_role(NULL) == S25U_ROLE_NONE);
    assert(s25u_ui_process_role("") == S25U_ROLE_NONE);
    assert(s25u_ui_process_role("backboardd") == S25U_ROLE_NONE);
    assert(s25u_ui_process_role("mediaserverd") == S25U_ROLE_NONE);
    assert(s25u_ui_process_role("SpringBoard") == S25U_ROLE_SPRINGBOARD);
    assert(s25u_ui_process_role("InputUI") == S25U_ROLE_INPUTUI);
    assert(s25u_ui_process_role("Preferences") == S25U_ROLE_UI_APP);
    assert(s25u_ui_process_role("WidgetRenderer_Default") == S25U_ROLE_UI_APP);
    assert(s25u_ui_process_role("MobileSafari") == S25U_ROLE_UI_APP);
    assert(s25u_ui_process_role("Camera") == S25U_ROLE_UI_APP);
    assert(s25u_ui_process_role("MobileSMS") == S25U_ROLE_UI_APP);
    assert(s25u_ui_process_role("Maps") == S25U_ROLE_UI_APP);
    assert(s25u_ui_process_role("MobilePhone") == S25U_ROLE_UI_APP);
    assert(s25u_ui_process_role("MobileSlideShow") == S25U_ROLE_UI_APP);
    assert(s25u_ui_process_role("FTMInternal") == S25U_ROLE_UI_APP);

    // Keyboard dock hooks must attach in SpringBoard, UI apps (MobileSafari/Preferences/etc.),
    // and InputUI, never in non-UI daemons.
    assert(!s25u_ui_role_hosts_keyboard_dock(S25U_ROLE_NONE));
    assert(s25u_ui_role_hosts_keyboard_dock(S25U_ROLE_SPRINGBOARD));
    assert(s25u_ui_role_hosts_keyboard_dock(S25U_ROLE_UI_APP));
    assert(s25u_ui_role_hosts_keyboard_dock(S25U_ROLE_INPUTUI));
}

static void test_qhd_portrait_geometry(void) {
    s25u_ui_layout_t l = s25u_ui_compute_layout(480.0, 1040.0, 3.0, "oneios-s25u-ui=1");
    assert(l.valid);
    assert(l.show_island);
    assert(approx(l.corner_radius, 19.0));
    assert(approx(l.ppi, 500.0));
    assert(approx(l.points_per_inch, 500.0 / 3.0));
    assert(approx(l.native_points_per_mm, 500.0 / 25.4 / 3.0));
    assert(approx(l.punch_hole.x, 228.5));
    assert(approx(l.punch_hole.y, 6.7));
    assert(approx(l.punch_hole.w, 23.0));
    assert(approx(l.punch_hole.h, 23.0));
    assert(approx(l.island_pill.x, 180.0));
    assert(approx(l.island_pill.y, 4.5));
    assert(approx(l.island_pill.w, 120.0));
    assert(approx(l.island_pill.h, 34.0));
    assert(approx(l.island_corner_radius, 17.0));
    // Island pill strictly encloses physical camera hole + ring on every side with margin.
    assert(l.island_pill.x < l.punch_hole.x);
    assert(l.island_pill.y <= l.punch_hole.y - 2.0 + 1e-6);
    assert(l.island_pill.x + l.island_pill.w > l.punch_hole.x + l.punch_hole.w);
    assert(l.island_pill.y + l.island_pill.h >= l.punch_hole.y + l.punch_hole.h + 4.0 - 1e-6);
    // Symmetric ears with >= 150 pt each for left clock and right icons.
    assert(l.left_ear.w >= 150.0);
    assert(approx(l.left_ear.w, l.right_ear.w));
    assert(l.left_ear.x + l.left_ear.w < l.island_pill.x);
    assert(l.right_ear.x > l.island_pill.x + l.island_pill.w);
    assert(approx(l.safe_area.top, 51.0));
    assert(approx(l.safe_area.bottom, 26.0));
    assert(approx(l.safe_area.left, 0.0));
    assert(approx(l.safe_area.right, 0.0));
    assert(approx(l.jindo_dy, 9.5));

    // When `oneios-s25u-ui-island=0` is set, safe areas and corner radius remain active
    // while `s25u_ui_island_enabled` disables island drawing.
    const char *island_off_args = "oneios-s25u-ui=1 oneios-s25u-ui-island=0";
    s25u_ui_layout_t l_off = s25u_ui_compute_layout(480.0, 1040.0, 3.0, island_off_args);
    assert(l_off.valid);
    assert(approx(l_off.corner_radius, 19.0));
    assert(approx(l_off.safe_area.top, 51.0));
    assert(!s25u_ui_island_enabled(island_off_args, true));
}

static void test_fhd_fallback_and_landscape(void) {
    s25u_ui_layout_t fhd = s25u_ui_compute_layout(360.0, 780.0, 3.0, "oneios-s25u-ui=1");
    assert(fhd.valid);
    assert(fhd.show_island);
    assert(approx(fhd.corner_radius, 14.0));
    assert(approx(fhd.ppi, 376.0));
    assert(approx(fhd.points_per_inch, 376.0 / 3.0));
    assert(approx(fhd.native_points_per_mm, 376.0 / 25.4 / 3.0));
    assert(approx(fhd.island_pill.y, 3.0));
    assert(fhd.island_pill.y <= fhd.punch_hole.y - 2.0 + 1e-6);
    assert(fhd.island_pill.y + fhd.island_pill.h >= fhd.punch_hole.y + fhd.punch_hole.h + 4.0 - 1e-6);
    assert(fhd.left_ear.w >= 100.0);
    assert(approx(fhd.safe_area.top, 46.0));
    assert(approx(fhd.safe_area.bottom, 22.0));
    assert(approx(fhd.jindo_dy, 8.0));

    s25u_ui_layout_t land = s25u_ui_compute_layout(1040.0, 480.0, 3.0, "oneios-s25u-ui=1");
    assert(land.valid);
    assert(!land.show_island);
    assert(approx(land.ppi, 500.0));
    assert(approx(land.points_per_inch, 500.0 / 3.0));
    assert(approx(land.native_points_per_mm, 500.0 / 25.4 / 3.0));
    assert(approx(land.safe_area.top, 0.0));
    assert(approx(land.safe_area.left, 46.0));
    assert(approx(land.safe_area.right, 46.0));
    assert(approx(land.safe_area.bottom, 21.0));
    assert(approx(land.jindo_dy, 0.0));
}

static void test_pill_override_and_clamping(void) {
    double w = 0.0, h = 0.0, y = 0.0;
    assert(s25u_ui_parse_pill_override("oneios-s25u-ui-pill=132x38@7.5", &w, &h, &y));
    assert(approx(w, 132.0) && approx(h, 38.0) && approx(y, 7.5));
    assert(!s25u_ui_parse_pill_override("oneios-s25u-ui-pill=10x10@0", &w, &h, &y));
    assert(!s25u_ui_parse_pill_override("oneios-s25u-ui-pill=120x36@bad", &w, &h, &y));

    // A requested pill starting below the camera hole must be clamped up/expanded so the hole never peeks out.
    s25u_ui_layout_t clamped = s25u_ui_compute_layout(480.0, 1040.0, 3.0, "oneios-s25u-ui=1 oneios-s25u-ui-pill=64x22@20");
    assert(clamped.valid && clamped.show_island);
    assert(clamped.island_pill.y <= clamped.punch_hole.y - 2.0 + 1e-6);
    assert(clamped.island_pill.y + clamped.island_pill.h >= clamped.punch_hole.y + clamped.punch_hole.h + 4.0 - 1e-6);
    assert(clamped.island_pill.w >= clamped.punch_hole.w + 12.0 - 1e-6);
}

static void test_pm_dpi_geometry(void) {
    const double ratio = 440.0 / 480.0;
    const double pts[] = { 2860.0 / 3.0, 953.0, 956.0 };
    for (size_t i = 0; i < sizeof(pts) / sizeof(pts[0]); i++) {
        s25u_ui_layout_t pm = s25u_ui_compute_layout(440.0, pts[i], 3.0, "oneios-s25u-ui=1");
        assert(pm.valid);
        assert(pm.show_island);
        assert(approx(pm.corner_radius, 17.5));
        assert(approx(pm.ppi, 460.0));
        assert(approx(pm.points_per_inch, 460.0 / 3.0));
        assert(approx(pm.native_points_per_mm, 460.0 / 25.4 / 3.0));
        assert(approx(pm.punch_hole.x + pm.punch_hole.w * 0.5, 220.0));
        assert(approx(pm.punch_hole.w, 23.0 * ratio));
        assert(approx(pm.punch_hole.h, 23.0 * ratio));
        assert(approx(pm.punch_hole.y, 6.7 * ratio));
        assert(approx(pm.island_pill.y, 4.0));
        assert(pm.island_pill.x < pm.punch_hole.x);
        assert(pm.island_pill.y <= pm.punch_hole.y - 2.0 + 1e-6);
        assert(pm.island_pill.x + pm.island_pill.w > pm.punch_hole.x + pm.punch_hole.w);
        assert(pm.island_pill.y + pm.island_pill.h >= pm.punch_hole.y + pm.punch_hole.h + 4.0 - 1e-6);
        assert(pm.left_ear.w >= 130.0);
        assert(approx(pm.left_ear.w, pm.right_ear.w));
        assert(approx(pm.safe_area.top, 50.0));
        assert(approx(pm.safe_area.bottom, 24.0));
        assert(approx(pm.jindo_dy, 10.0));
    }

    s25u_ui_layout_t land = s25u_ui_compute_layout(2860.0 / 3.0, 440.0, 3.0, "oneios-s25u-ui=1");
    assert(land.valid);
    assert(!land.show_island);
    assert(approx(land.ppi, 460.0));
    assert(approx(land.points_per_inch, 460.0 / 3.0));
    assert(approx(land.native_points_per_mm, 460.0 / 25.4 / 3.0));
    assert(approx(land.corner_radius, 17.5));
    assert(approx(land.safe_area.top, 0.0));
    assert(approx(land.safe_area.left, 42.0));
    assert(approx(land.safe_area.right, 42.0));
    assert(approx(land.safe_area.bottom, 21.0));
    assert(approx(land.jindo_dy, 0.0));
}

static void test_unrecognized_screen_inert(void) {
    // Non-S25U screen size (e.g. 390x844 or 430x932) must yield valid=false so nothing overrides it.
    assert(!s25u_ui_compute_layout(390.0, 844.0, 3.0, "oneios-s25u-ui=1").valid);
    assert(!s25u_ui_compute_layout(430.0, 932.0, 3.0, "oneios-s25u-ui=1").valid);
    assert(!s25u_ui_compute_layout(0.0, 1040.0, 3.0, "oneios-s25u-ui=1").valid);
}

static void test_strip_ampm(void) {
    char buf[32];

    s25u_ui_strip_ampm("9:50\xE2\x80\xAF" "PM", buf, sizeof(buf));
    assert(strcmp(buf, "9:50") == 0);

    s25u_ui_strip_ampm("12:05 AM", buf, sizeof(buf));
    assert(strcmp(buf, "12:05") == 0);

    s25u_ui_strip_ampm("9:50\xC2\xA0" "am", buf, sizeof(buf));
    assert(strcmp(buf, "9:50") == 0);

    s25u_ui_strip_ampm("9:50PM", buf, sizeof(buf));
    assert(strcmp(buf, "9:50") == 0);

    s25u_ui_strip_ampm("12:05 p.m. ", buf, sizeof(buf));
    assert(strcmp(buf, "12:05") == 0);

    s25u_ui_strip_ampm("9:50 \xC2\xA0\xE2\x80\xAF" "PM\xE2\x80\xAF ", buf, sizeof(buf));
    assert(strcmp(buf, "9:50") == 0);

    s25u_ui_strip_ampm("21:50", buf, sizeof(buf));
    assert(strcmp(buf, "21:50") == 0);

    s25u_ui_strip_ampm("21:50\xE2\x80\xAF", buf, sizeof(buf));
    assert(strcmp(buf, "21:50") == 0);

    s25u_ui_strip_ampm("21:50\xC2\xA0 ", buf, sizeof(buf));
    assert(strcmp(buf, "21:50") == 0);

    s25u_ui_strip_ampm("", buf, sizeof(buf));
    assert(strcmp(buf, "") == 0);

    s25u_ui_strip_ampm(NULL, buf, sizeof(buf));
    assert(strcmp(buf, "") == 0);

    s25u_ui_strip_ampm("AM", buf, sizeof(buf));
    assert(strcmp(buf, "") == 0);

    // Tiny buffers and in-place aliasing remain safely NUL-terminated.
    char tiny5[5];
    s25u_ui_strip_ampm("9:50\xE2\x80\xAF" "PM", tiny5, sizeof(tiny5));
    assert(strcmp(tiny5, "9:50") == 0);

    char tiny3[3];
    s25u_ui_strip_ampm("9:50\xE2\x80\xAF" "PM", tiny3, sizeof(tiny3));
    assert(strcmp(tiny3, "9:") == 0);

    char tiny1[1] = {'x'};
    s25u_ui_strip_ampm("9:50\xE2\x80\xAF" "PM", tiny1, sizeof(tiny1));
    assert(tiny1[0] == '\0');

    char sentinel[2] = {'Z', '\0'};
    s25u_ui_strip_ampm("9:50\xE2\x80\xAF" "PM", sentinel, 0);
    assert(sentinel[0] == 'Z');
    s25u_ui_strip_ampm("9:50\xE2\x80\xAF" "PM", NULL, 16);

    snprintf(buf, sizeof(buf), "9:50\xE2\x80\xAF" "PM");
    s25u_ui_strip_ampm(buf, buf, sizeof(buf));
    assert(strcmp(buf, "9:50") == 0);
}

static void test_overlay_visibility(void) {
    bool pill = false;
    bool clock = false;

    // Landscape disables both pill and clock (even when fallback clock opt-in is set).
    s25u_ui_overlay_visibility(false, false, false, false, false, false, true, &pill, &clock);
    assert(!pill && !clock);
    s25u_ui_overlay_visibility(false, false, false, false, false, true, true, &pill, &clock);
    assert(!pill && !clock);

    // Island disabled (island-notch-location=off or oneios-s25u-ui-island=0):
    // never draw the fallback black pill even in portrait without native aperture.
    s25u_ui_overlay_visibility(true, false, false, false, false, false, false, &pill, &clock);
    assert(!pill && !clock);
    s25u_ui_overlay_visibility(true, false, true, false, false, true, false, &pill, &clock);
    assert(!pill && !clock);
    s25u_ui_overlay_visibility(true, false, false, false, false, true, false, &pill, &clock);
    assert(!pill && clock);

    // Default (enable_fallback_clock = false): never draw a duplicate clock over foreground apps' native status bars.
    s25u_ui_overlay_visibility(true, false, false, false, false, false, true, &pill, &clock);
    assert(pill && !clock);
    s25u_ui_overlay_visibility(true, true, false, false, false, false, true, &pill, &clock);
    assert(!pill && !clock);

    // Opt-in fallback clock (oneios-s25u-ui-clock=1):
    // Native SBSystemAperture suppresses fallback pill (never duplicate Dynamic Island).
    s25u_ui_overlay_visibility(true, true, true, false, false, true, true, &pill, &clock);
    assert(!pill && !clock);

    s25u_ui_overlay_visibility(true, true, false, false, false, true, true, &pill, &clock);
    assert(!pill && clock);

    // Cover Sheet / Lock Screen suppresses fallback clock even when SystemStatusUI omits left-ear time.
    s25u_ui_overlay_visibility(true, true, false, false, true, true, true, &pill, &clock);
    assert(!pill && !clock);

    s25u_ui_overlay_visibility(true, false, false, false, true, true, true, &pill, &clock);
    assert(pill && !clock);

    // Hidden status bar suppresses clock; absent native aperture allows fallback pill.
    s25u_ui_overlay_visibility(true, false, false, true, false, true, true, &pill, &clock);
    assert(pill && !clock);

    s25u_ui_overlay_visibility(true, false, false, false, false, true, true, &pill, &clock);
    assert(pill && clock);

    // NULL output pointers are guarded.
    s25u_ui_overlay_visibility(true, false, false, false, false, false, true, &pill, NULL);
    assert(pill);
    s25u_ui_overlay_visibility(true, true, false, false, false, true, true, NULL, &clock);
    assert(clock);
    s25u_ui_overlay_visibility(true, false, false, false, false, false, true, NULL, NULL);
}

static void test_jindo_dy_and_fallback_clock_collision(void) {
    double dy = 0.0;
    assert(s25u_ui_parse_jindo_dy_override("oneios-s25u-ui-jindo-dy=0", &dy) && approx(dy, 0.0));
    assert(s25u_ui_parse_jindo_dy_override("oneios-s25u-ui-jindo-dy=7.25", &dy) && approx(dy, 7.25));
    assert(s25u_ui_parse_jindo_dy_override("oneios-s25u-ui-jindo-dy=12", &dy) && approx(dy, 12.0));
    assert(s25u_ui_parse_jindo_dy_override("oneios-s25u-ui-jindo-dy=4 oneios-s25u-ui-jindo-dy=8.5", &dy) &&
           approx(dy, 8.5));
    assert(!s25u_ui_parse_jindo_dy_override("oneios-s25u-ui-jindo-dy=-1", &dy));
    assert(!s25u_ui_parse_jindo_dy_override("oneios-s25u-ui-jindo-dy=12.5", &dy));
    assert(!s25u_ui_parse_jindo_dy_override("oneios-s25u-ui-jindo-dy=abc", &dy));
    assert(!s25u_ui_parse_jindo_dy_override("oneios-s25u-ui-jindo-dy=5pt", &dy));

    // Portrait defaults: 9.5 pt for QHD+ (>= 460), 10.0 pt for Pro Max DPI (>= 420),
    // 8.0 pt for FHD+ (< 420), 0.0 in landscape.
    assert(approx(s25u_ui_jindo_portrait_dy(480.0, 1040.0, ""), 9.5));
    assert(approx(s25u_ui_jindo_portrait_dy(440.0, 953.3333, NULL), 10.0));
    assert(approx(s25u_ui_jindo_portrait_dy(420.0, 900.0, NULL), 10.0));
    assert(approx(s25u_ui_jindo_portrait_dy(360.0, 780.0, ""), 8.0));
    assert(approx(s25u_ui_jindo_portrait_dy(1040.0, 480.0, "oneios-s25u-ui-jindo-dy=8"), 0.0));
    assert(approx(s25u_ui_jindo_portrait_dy(480.0, 1040.0, "oneios-s25u-ui-jindo-dy=6.5"), 6.5));
    assert(approx(s25u_ui_jindo_portrait_dy(440.0, 953.3333, "oneios-s25u-jindo-dy=9.25"), 9.25));
    assert(approx(s25u_ui_jindo_portrait_dy(480.0, 1040.0, "oneios-s25u-ui-jindo-dy=0"), 0.0));

    s25u_ui_layout_t qhd = s25u_ui_compute_layout(480.0, 1040.0, 3.0, "oneios-s25u-ui=1");
    s25u_ui_layout_t fhd = s25u_ui_compute_layout(360.0, 780.0, 3.0, "oneios-s25u-ui=1");
    s25u_ui_layout_t land = s25u_ui_compute_layout(1040.0, 480.0, 3.0, "oneios-s25u-ui=1");
    s25u_rect_t r = {0};

    // Clear left ear keeps full left_ear box.
    assert(s25u_ui_fallback_clock_rect(&qhd, 0.0, &r));
    assert(approx(r.x, qhd.left_ear.x) && approx(r.w, qhd.left_ear.w));

    // FHD+ with `CARRIER` occupying x=12..82 (ear_right=118) leaves 30 pt < 46 pt -> hidden to prevent overlap.
    assert(!s25u_ui_fallback_clock_rect(&fhd, 82.0, &r));

    // QHD+ with `CARRIER` occupying x=16..86 (ear_right=169) shifts fallback clock right to 92..169.
    assert(s25u_ui_fallback_clock_rect(&qhd, 86.0, &r));
    assert(approx(r.x, 92.0) && approx(r.x + r.w, qhd.left_ear.x + qhd.left_ear.w));

    // QHD+ with long label occupying x=16..140 leaves 23 pt < 46 pt -> hidden.
    assert(!s25u_ui_fallback_clock_rect(&qhd, 140.0, &r));

    // Landscape or NULL layout never returns a fallback clock rect.
    assert(!s25u_ui_fallback_clock_rect(&land, 0.0, &r));
    assert(!s25u_ui_fallback_clock_rect(NULL, 0.0, &r));

    // Measured idle and expanded pill dy:
    // - 440x953 targets 4.0 pt (14.0 -> dy = 10.0 pt), enclosing punch_hole y=6.14..27.23 pt cleanly.
    // - QHD+ targets 4.5 pt (14.0 -> dy = 9.5 pt), enclosing punch_hole y=6.7..29.7 pt cleanly.
    // - FHD+ targets 3.0 pt (11.0 -> dy = 8.0 pt), enclosing punch_hole y=5.03..22.28 pt cleanly.
    s25u_ui_layout_t pm = s25u_ui_compute_layout(440.0, 2860.0 / 3.0, 3.0, "oneios-s25u-ui=1");
    double pm_dy = s25u_ui_jindo_dy_for_pill(14.0, 36.6667, &pm, "");
    assert(approx(pm_dy, 10.0));
    assert(14.0 - pm_dy <= pm.punch_hole.y - 2.0 + 1e-6);
    assert((14.0 - pm_dy) + 36.6667 >= pm.punch_hole.y + pm.punch_hole.h + 8.0 - 1e-6);

    // Expanded green Call pill (220x36.7 @ y=14.0) and tall Live Activity card (370x160 @ y=11.0)
    // keep top y = 4.0 pt without dropping down or clipping above top bezel.
    double pm_call_dy = s25u_ui_jindo_dy_for_pill(14.0, 36.6667, &pm, "");
    assert(approx(pm_call_dy, 10.0));
    double pm_tall_dy = s25u_ui_jindo_dy_for_pill(11.0, 160.0, &pm, "");
    assert(approx(pm_tall_dy, 7.0));
    assert(11.0 - pm_tall_dy <= pm.punch_hole.y - 2.0 + 1e-6);

    double qhd_dy = s25u_ui_jindo_dy_for_pill(14.0, 36.6667, &qhd, "");
    assert(approx(qhd_dy, 9.5));
    assert(14.0 - qhd_dy <= qhd.punch_hole.y - 2.0 + 1e-6);
    assert((14.0 - qhd_dy) + 36.6667 >= qhd.punch_hole.y + qhd.punch_hole.h + 8.0 - 1e-6);

    double fhd_dy = s25u_ui_jindo_dy_for_pill(11.0, 34.0, &fhd, "");
    assert(approx(fhd_dy, 8.0));
    assert(11.0 - fhd_dy <= fhd.punch_hole.y - 2.0 + 1e-6);
    assert((11.0 - fhd_dy) + 34.0 >= fhd.punch_hole.y + fhd.punch_hole.h + 8.0 - 1e-6);

    // Landscape or already-high pill (e.g. 3.0 pt) clamps to 0.0 (never slams into top bezel).
    assert(approx(s25u_ui_jindo_dy_for_pill(3.0, 36.6667, &pm, ""), 0.0));
    assert(approx(s25u_ui_jindo_dy_for_pill(14.0, 36.6667, &land, ""), 0.0));
    // Explicit bootarg override `oneios-s25u-jindo-dy=` honored in portrait, 0.0 in landscape.
    assert(approx(s25u_ui_jindo_dy_for_pill(14.0, 36.6667, &pm, "oneios-s25u-jindo-dy=6.25"), 6.25));
    assert(approx(s25u_ui_jindo_dy_for_pill(14.0, 36.6667, &land, "oneios-s25u-jindo-dy=6.25"), 0.0));
    // Upper clamp prevents pill top from going above 3.5 pt (440/480) or 3.0 pt (360).
    assert(approx(s25u_ui_jindo_dy_for_pill(6.0, 36.6667, &pm, "oneios-s25u-ui=1"), 2.0));
    assert(approx(s25u_ui_jindo_dy_for_pill(3.4, 36.6667, &pm, ""), 0.0));
    assert(approx(s25u_ui_jindo_dy_for_pill(12.0, 36.6667, &fhd, ""), 9.0));
    assert(approx(s25u_ui_jindo_dy_for_pill(2.5, 36.6667, &fhd, ""), 0.0));
}

static void test_dock_item_clamping(void) {
    s25u_ui_layout_t pm_land = s25u_ui_compute_layout(2860.0 / 3.0, 440.0, 3.0, "oneios-s25u-ui=1");
    s25u_ui_layout_t pm_port = s25u_ui_compute_layout(440.0, 2860.0 / 3.0, 3.0, "oneios-s25u-ui=1");
    s25u_ui_layout_t qhd_port = s25u_ui_compute_layout(480.0, 1040.0, 3.0, "oneios-s25u-ui=1");
    s25u_ui_layout_t fhd_port = s25u_ui_compute_layout(360.0, 780.0, 3.0, "oneios-s25u-ui=1");
    assert(pm_land.valid && !pm_land.show_island);
    assert(approx(pm_land.safe_area.left, 42.0));
    assert(approx(pm_land.safe_area.right, 42.0));
    assert(approx(pm_land.safe_area.bottom, 21.0));

    // Verify dock insets for landscape and all 3 portrait DPI profiles.
    s25u_edge_insets_t in_land = s25u_ui_dock_insets(&pm_land);
    assert(approx(in_land.left, 42.0) && approx(in_land.right, 42.0) && approx(in_land.bottom, 21.0));
    s25u_edge_insets_t in_pm = s25u_ui_dock_insets(&pm_port);
    assert(approx(in_pm.left, 22.0) && approx(in_pm.right, 22.0) && approx(in_pm.bottom, 24.0));
    s25u_edge_insets_t in_qhd = s25u_ui_dock_insets(&qhd_port);
    assert(approx(in_qhd.left, 23.0) && approx(in_qhd.right, 23.0) && approx(in_qhd.bottom, 26.0));
    s25u_edge_insets_t in_fhd = s25u_ui_dock_insets(&fhd_port);
    assert(approx(in_fhd.left, 20.0) && approx(in_fhd.right, 20.0) && approx(in_fhd.bottom, 22.0));

    // Landscape: left emoji/globe dock button gets clamped inside {left:42, bottom:21}.
    s25u_rect_t left_emoji = { 8.0, 20.0, 44.0, 44.0 };
    s25u_rect_t clamped_l = s25u_ui_clamp_dock_item_frame(left_emoji, 953.3333, 75.0, &pm_land);
    assert(approx(clamped_l.x, 42.0));
    assert(approx(clamped_l.y, 10.0));
    assert(approx(clamped_l.w, 44.0) && approx(clamped_l.h, 44.0));

    // Landscape: right dictation dock button clamped inside {right:42, bottom:21}.
    s25u_rect_t right_mic = { 901.0, 12.0, 44.0, 44.0 };
    s25u_rect_t clamped_r = s25u_ui_clamp_dock_item_frame(right_mic, 953.3333, 75.0, &pm_land);
    assert(approx(clamped_r.x, 953.3333 - 42.0 - 44.0));
    assert(approx(clamped_r.y, 10.0));

    // Landscape: already-safe center dock item remains untouched.
    s25u_rect_t center_btn = { 450.0, 5.0, 44.0, 44.0 };
    s25u_rect_t clamped_c = s25u_ui_clamp_dock_item_frame(center_btn, 953.3333, 75.0, &pm_land);
    assert(approx(clamped_c.x, 450.0) && approx(clamped_c.y, 5.0));

    // Portrait (440 pt): clipped left Emoji icon at x=-12 or x=0 gets clamped cleanly inside
    // {left:22, bottom:24}, and clipped right Dictation icon inside {right:22, bottom:24}.
    s25u_rect_t port_clipped_l = { -12.0, 20.0, 44.0, 44.0 };
    s25u_rect_t port_clamped_l = s25u_ui_clamp_dock_item_frame(port_clipped_l, 440.0, 75.0, &pm_port);
    assert(approx(port_clamped_l.x, 22.0) && approx(port_clamped_l.y, 7.0));

    s25u_rect_t port_edge_l = { 0.0, 15.0, 44.0, 44.0 };
    s25u_rect_t port_clamped_edge_l = s25u_ui_clamp_dock_item_frame(port_edge_l, 440.0, 75.0, &pm_port);
    assert(approx(port_clamped_edge_l.x, 22.0) && approx(port_clamped_edge_l.y, 7.0));

    s25u_rect_t port_clipped_r = { 404.0, 18.0, 44.0, 44.0 };
    s25u_rect_t port_clamped_r = s25u_ui_clamp_dock_item_frame(port_clipped_r, 440.0, 75.0, &pm_port);
    assert(approx(port_clamped_r.x, 440.0 - 22.0 - 44.0) && approx(port_clamped_r.y, 7.0));

    // Portrait: already-safe center or inset item stays untouched.
    s25u_rect_t port_safe = { 24.0, 4.0, 44.0, 44.0 };
    s25u_rect_t port_kept = s25u_ui_clamp_dock_item_frame(port_safe, 440.0, 75.0, &pm_port);
    assert(approx(port_kept.x, 24.0) && approx(port_kept.y, 4.0));

    // Custom uncovered insets (when superview already absorbed bottom margin).
    s25u_edge_insets_t uncovered = { 0.0, 18.0, 0.0, 18.0 };
    s25u_rect_t custom = s25u_ui_clamp_rect_with_insets(port_edge_l, 440.0, 50.0, uncovered);
    assert(approx(custom.x, 18.0) && approx(custom.y, 6.0));

    // Glyph-aware dock adjustment (440x953.33 portrait): handles native touch-padded outer
    // dock item frames without outer clamping, centered icons, negative imageEdgeInsets, and
    // zero-glyph fallback.
    s25u_rect_t native_port_btn = { 2.45, -1.63, 80.13, 68.74 };
    s25u_rect_t native_port_glyph = { 26.57, 16.63, 27.0, 27.0 };
    s25u_rect_t adj_native_port = s25u_ui_adjust_dock_item_for_glyph(
        native_port_btn, native_port_glyph, 440.0, 75.0, in_pm);
    assert(approx(adj_native_port.x, 2.45) && approx(adj_native_port.y, -1.63));
    assert(approx(adj_native_port.w, 80.13) && approx(adj_native_port.h, 68.74));

    // Native landscape dock item (y = -23.63 touch padding, glyph y = 15..42) nudges x right
    // past insets.left = 42 while preserving y = -23.63.
    s25u_rect_t native_land_btn = { 2.45, -23.63, 80.13, 68.74 };
    s25u_rect_t native_land_glyph = { 26.57, 38.63, 27.0, 27.0 };
    s25u_rect_t adj_native_land = s25u_ui_adjust_dock_item_for_glyph(
        native_land_btn, native_land_glyph, 953.3333, 75.0, in_land);
    assert(approx(adj_native_land.x + native_land_glyph.x, 42.0));
    assert(approx(adj_native_land.y, -23.63));

    // Zero-glyph fallback still clamps the outer item frame.
    s25u_rect_t empty_glyph = { 0.0, 0.0, 0.0, 0.0 };
    s25u_rect_t adj_fallback = s25u_ui_adjust_dock_item_for_glyph(
        port_edge_l, empty_glyph, 440.0, 75.0, in_pm);
    assert(approx(adj_fallback.x, 22.0) && approx(adj_fallback.y, 7.0));

    s25u_rect_t centered_glyph = { 10.0, 10.0, 24.0, 24.0 };
    s25u_rect_t adj_centered = s25u_ui_adjust_dock_item_for_glyph(port_edge_l, centered_glyph, 440.0, 75.0, in_pm);
    assert(approx(adj_centered.x, 12.0) && approx(adj_centered.y, 15.0));
    assert(adj_centered.x + centered_glyph.x >= 22.0);
    assert(adj_centered.y + centered_glyph.y + centered_glyph.h <= 75.0 - 24.0 + 1e-6);

    s25u_rect_t small_left_btn = { 4.0, 22.0, 28.0, 28.0 };
    s25u_rect_t neg_left_glyph = { -4.0, 2.0, 30.0, 30.0 };
    s25u_rect_t adj_left = s25u_ui_adjust_dock_item_for_glyph(small_left_btn, neg_left_glyph, 440.0, 75.0, in_pm);
    assert(approx(adj_left.x, 26.0) && approx(adj_left.y, 19.0));
    assert(approx(adj_left.x + neg_left_glyph.x, 22.0));
    assert(approx(adj_left.y + neg_left_glyph.y + neg_left_glyph.h, 75.0 - 24.0));

    s25u_rect_t small_right_btn = { 408.0, 22.0, 28.0, 28.0 };
    s25u_rect_t neg_right_glyph = { 2.0, 2.0, 30.0, 30.0 };
    s25u_rect_t adj_right = s25u_ui_adjust_dock_item_for_glyph(small_right_btn, neg_right_glyph, 440.0, 75.0, in_pm);
    assert(approx(adj_right.x, 386.0) && approx(adj_right.y, 19.0));
    assert(approx(adj_right.x + neg_right_glyph.x + neg_right_glyph.w, 440.0 - 22.0));
    assert(approx(adj_right.y + neg_right_glyph.y + neg_right_glyph.h, 75.0 - 24.0));

    // Landscape glyph overhang clears 42 pt bezel cutout and 21 pt bottom margin.
    s25u_rect_t land_left_btn = { 8.0, 12.0, 28.0, 28.0 };
    s25u_rect_t adj_land = s25u_ui_adjust_dock_item_for_glyph(land_left_btn, neg_left_glyph, 953.3333, 75.0, in_land);
    assert(approx(adj_land.x, 46.0));
    assert(approx(adj_land.x + neg_left_glyph.x, 42.0));
    assert(adj_land.y + neg_left_glyph.y + neg_left_glyph.h <= 75.0 - 21.0 + 1e-6);

    // Narrow container never pushes a left-aligned glyph off the right edge.
    s25u_rect_t narrow_btn = { 0.0, 0.0, 40.0, 40.0 };
    s25u_rect_t narrow_glyph = { 6.0, -4.0, 27.0, 27.0 };
    s25u_rect_t adj_narrow = s25u_ui_adjust_dock_item_for_glyph(narrow_btn, narrow_glyph, 50.0, 75.0, in_pm);
    assert(approx(adj_narrow.x, 0.0) && approx(adj_narrow.y, 4.0));
}

static void test_island_rect_and_corner_radius(void) {
    // Native QHD+ idle Jindo pill (125.333 x 36.6667 centered at 240 pt) and FHD+ idle pill.
    assert(s25u_ui_is_island_rect(177.3333, 11.0, 125.3333, 36.6667, 480.0, 1040.0));
    assert(s25u_ui_is_island_rect(117.3333, 8.0, 125.3333, 36.6667, 360.0, 780.0));
    // Expanded Live Activity card centered at top.
    assert(s25u_ui_is_island_rect(55.0, 11.0, 370.0, 160.0, 480.0, 1040.0));

    // Boundary values for screen, size, y, and horizontal centering.
    assert(s25u_ui_is_island_rect(135.0, -20.0, 30.0, 20.0, 300.0, 300.0));
    assert(s25u_ui_is_island_rect(20.0, 100.0, 440.0, 220.0, 480.0, 1040.0));
    assert(!s25u_ui_is_island_rect(135.0, 11.0, 30.0, 20.0, 299.9, 300.0));
    assert(!s25u_ui_is_island_rect(135.0, 11.0, 30.0, 20.0, 300.0, 299.9));
    assert(!s25u_ui_is_island_rect(225.0, 11.0, 29.99, 36.0, 480.0, 1040.0));
    assert(!s25u_ui_is_island_rect(19.99, 11.0, 440.01, 36.0, 480.0, 1040.0));
    assert(!s25u_ui_is_island_rect(180.0, 11.0, 120.0, 19.99, 480.0, 1040.0));
    assert(!s25u_ui_is_island_rect(180.0, 11.0, 120.0, 220.01, 480.0, 1040.0));
    assert(!s25u_ui_is_island_rect(180.0, -20.01, 120.0, 36.0, 480.0, 1040.0));
    assert(!s25u_ui_is_island_rect(180.0, 100.01, 120.0, 36.0, 480.0, 1040.0));

    // Full-screen containers and off-center ear icons are excluded.
    assert(!s25u_ui_is_island_rect(0.0, 0.0, 480.0, 1040.0, 480.0, 1040.0));
    assert(!s25u_ui_is_island_rect(0.0, 0.0, 360.0, 780.0, 360.0, 780.0));
    assert(!s25u_ui_is_island_rect(16.0, 12.0, 60.0, 22.0, 480.0, 1040.0));
    assert(!s25u_ui_is_island_rect(400.0, 12.0, 60.0, 22.0, 480.0, 1040.0));
    assert(s25u_ui_is_island_rect(90.0, 12.0, 60.0, 22.0, 480.0, 1040.0));
    assert(!s25u_ui_is_island_rect(89.9, 12.0, 60.0, 22.0, 480.0, 1040.0));
    assert(s25u_ui_is_island_rect(330.0, 12.0, 60.0, 22.0, 480.0, 1040.0));
    assert(!s25u_ui_is_island_rect(330.1, 12.0, 60.0, 22.0, 480.0, 1040.0));

    // Non-finite inputs must be rejected safely.
    assert(!s25u_ui_is_island_rect(NAN, 11.0, 125.0, 36.0, 480.0, 1040.0));
    assert(!s25u_ui_is_island_rect(177.0, INFINITY, 125.0, 36.0, 480.0, 1040.0));
    assert(!s25u_ui_is_island_rect(177.0, 11.0, -INFINITY, 36.0, 480.0, 1040.0));
    assert(!s25u_ui_is_island_rect(177.0, 11.0, 125.0, NAN, 480.0, 1040.0));
    assert(!s25u_ui_is_island_rect(177.0, 11.0, 125.0, 36.0, INFINITY, 1040.0));
    assert(!s25u_ui_is_island_rect(177.0, 11.0, 125.0, 36.0, 480.0, NAN));

    // Corner radius: semicircle capsule for idle pills, capped at 44 pt for tall Live Activities.
    assert(approx(s25u_ui_pill_corner_radius(125.3333, 36.6667), 36.6667 * 0.5));
    assert(approx(s25u_ui_pill_corner_radius(120.0, 34.0), 17.0));
    assert(approx(s25u_ui_pill_corner_radius(370.0, 160.0), 44.0));
    assert(approx(s25u_ui_pill_corner_radius(88.0, 200.0), 44.0));
    assert(approx(s25u_ui_pill_corner_radius(60.0, 200.0), 30.0));
    assert(approx(s25u_ui_pill_corner_radius(0.0, 36.0), 0.0));
    assert(approx(s25u_ui_pill_corner_radius(120.0, -4.0), 0.0));
    assert(approx(s25u_ui_pill_corner_radius(NAN, 36.0), 0.0));
    assert(approx(s25u_ui_pill_corner_radius(120.0, INFINITY), 0.0));

    // Idle vs expanded aperture size classifier (prevents transparent 145.3x52 wrapper false positives).
    assert(s25u_ui_is_idle_aperture_size(125.3333, 36.6667));
    assert(s25u_ui_is_idle_aperture_size(120.0, 34.0));
    assert(s25u_ui_is_idle_aperture_size(132.0, 42.0));
    assert(!s25u_ui_is_idle_aperture_size(132.01, 42.0));
    assert(!s25u_ui_is_idle_aperture_size(125.3333, 42.01));
    assert(!s25u_ui_is_idle_aperture_size(145.3, 52.0));
    assert(!s25u_ui_is_idle_aperture_size(220.0, 36.7));
    assert(!s25u_ui_is_idle_aperture_size(370.0, 160.0));
    assert(!s25u_ui_is_idle_aperture_size(0.0, 36.0));
    assert(!s25u_ui_is_idle_aperture_size(120.0, 0.0));
    assert(!s25u_ui_is_idle_aperture_size(-125.0, 36.0));
    assert(!s25u_ui_is_idle_aperture_size(NAN, 36.0));
    assert(!s25u_ui_is_idle_aperture_size(125.0, INFINITY));
    assert(!s25u_ui_is_idle_aperture_size(-INFINITY, 36.0));
}

static void test_enlarged_aperture_transform_and_status_bar(void) {
    s25u_ui_layout_t pm = s25u_ui_compute_layout(440.0, 2860.0 / 3.0, 3.0, "oneios-s25u-ui=1");
    s25u_ui_layout_t qhd = s25u_ui_compute_layout(480.0, 1040.0, 3.0, "oneios-s25u-ui=1");
    s25u_ui_layout_t fhd = s25u_ui_compute_layout(360.0, 780.0, 3.0, "oneios-s25u-ui=1");
    s25u_ui_layout_t land = s25u_ui_compute_layout(2860.0 / 3.0, 440.0, 3.0, "oneios-s25u-ui=1");

    // 440x953.33 idle pill (125.3333 x 36.6667 @ y=14.0): uniform ~1.2727x scale -> y=4.0..50.67 (cy=27.335).
    double win_h = 2860.0 / 3.0;
    double cy = win_h * 0.5;
    s25u_aperture_transform_t at_pm = s25u_ui_aperture_transform_for_pill(
        14.0, 125.3333, 36.6667, win_h, &pm, "");
    assert(at_pm.valid);
    double expected_sy = (50.67 - 4.0) / 36.67;
    assert(approx(at_pm.sx, expected_sy) && approx(at_pm.sy, expected_sy));
    double mapped_top = cy + at_pm.sy * (14.0 - cy) + at_pm.ty;
    double mapped_bot = cy + at_pm.sy * (14.0 + 36.67 - cy) + at_pm.ty;
    assert(approx(mapped_top, 4.0) && approx(mapped_bot, 50.67));
    assert(125.3333 * at_pm.sx > 159.0 && 125.3333 * at_pm.sx < 160.0);

    // Minor spring-bounce jitter near nominal (14.0, 36.67) snaps to identical transform.
    s25u_aperture_transform_t at_jit1 = s25u_ui_aperture_transform_for_pill(
        14.7, 125.3333, 36.0, win_h, &pm, "");
    s25u_aperture_transform_t at_jit2 = s25u_ui_aperture_transform_for_pill(
        13.3, 125.3333, 37.5, win_h, &pm, "");
    assert(approx(at_jit1.sx, at_pm.sx) && approx(at_jit1.sy, at_pm.sy) && approx(at_jit1.ty, at_pm.ty));
    assert(approx(at_jit2.sx, at_pm.sx) && approx(at_jit2.sy, at_pm.sy) && approx(at_jit2.ty, at_pm.ty));

    // Compact wide Call pill (235.7 x 36.67 @ y=14.0): width capped at 256.0 pt, height still 4.0..50.67.
    s25u_aperture_transform_t at_call = s25u_ui_aperture_transform_for_pill(
        14.0, 235.7, 36.67, win_h, &pm, "");
    assert(at_call.valid);
    assert(approx(at_call.sy, expected_sy));
    assert(approx(235.7 * at_call.sx, 256.0));
    assert(approx(cy + at_call.sy * (14.0 - cy) + at_call.ty, 4.0));
    assert(approx(cy + at_call.sy * (14.0 + 36.67 - cy) + at_call.ty, 50.67));

    // Tall expanded Live Activity (370x160 @ y=11.0): undistorted 1.0x scale, pure translate to y=4.0.
    s25u_aperture_transform_t at_tall = s25u_ui_aperture_transform_for_pill(
        11.0, 370.0, 160.0, win_h, &pm, "");
    assert(at_tall.valid && approx(at_tall.sx, 1.0) && approx(at_tall.sy, 1.0) && approx(at_tall.ty, -7.0));

    // QHD+ (480x1040) and FHD+ (360x780) targets.
    s25u_aperture_transform_t at_qhd = s25u_ui_aperture_transform_for_pill(
        14.0, 125.3333, 36.67, 1040.0, &qhd, "");
    assert(at_qhd.valid);
    assert(approx(520.0 + at_qhd.sy * (14.0 - 520.0) + at_qhd.ty, 4.5));
    assert(approx(520.0 + at_qhd.sy * (14.0 + 36.67 - 520.0) + at_qhd.ty, 50.67));

    s25u_aperture_transform_t at_fhd = s25u_ui_aperture_transform_for_pill(
        11.0, 125.3333, 34.0, 780.0, &fhd, "");
    assert(at_fhd.valid);
    assert(approx(390.0 + at_fhd.sy * (11.0 - 390.0) + at_fhd.ty, 3.0));
    assert(approx(390.0 + at_fhd.sy * (11.0 + 34.0 - 390.0) + at_fhd.ty, 48.0));

    // Optional bootarg overrides: jindo-bot and jindo-dy.
    s25u_aperture_transform_t at_bot = s25u_ui_aperture_transform_for_pill(
        14.0, 125.3333, 36.67, win_h, &pm, "oneios-s25u-jindo-bot=48.0");
    assert(at_bot.valid);
    assert(approx(cy + at_bot.sy * (14.0 - cy) + at_bot.ty, 4.0));
    assert(approx(cy + at_bot.sy * (14.0 + 36.67 - cy) + at_bot.ty, 48.0));

    s25u_aperture_transform_t at_dy = s25u_ui_aperture_transform_for_pill(
        14.0, 125.3333, 36.67, win_h, &pm, "oneios-s25u-jindo-dy=8.0");
    assert(at_dy.valid && approx(at_dy.sx, 1.0) && approx(at_dy.sy, 1.0) && approx(at_dy.ty, -8.0));

    s25u_aperture_transform_t at_dy0 = s25u_ui_aperture_transform_for_pill(
        14.0, 125.3333, 36.67, win_h, &pm, "oneios-s25u-jindo-dy=0");
    assert(at_dy0.valid && approx(at_dy0.sx, 1.0) && approx(at_dy0.sy, 1.0) && approx(at_dy0.ty, 0.0));

    // Landscape returns identity; invalid inputs return valid=false.
    s25u_aperture_transform_t at_land = s25u_ui_aperture_transform_for_pill(
        14.0, 125.3333, 36.67, 440.0, &land, "");
    assert(at_land.valid && approx(at_land.sx, 1.0) && approx(at_land.sy, 1.0) && approx(at_land.ty, 0.0));
    assert(!s25u_ui_aperture_transform_for_pill(14.0, 0.0, 36.67, win_h, &pm, "").valid);
    assert(!s25u_ui_aperture_transform_for_pill(14.0, 125.3333, 36.67, 0.0, &pm, "").valid);
    assert(!s25u_ui_aperture_transform_for_pill(NAN, 125.3333, 36.67, win_h, &pm, "").valid);
    assert(!s25u_ui_aperture_transform_for_pill(14.0, 125.3333, 36.67, win_h, NULL, "").valid);

    // Portrait status bar alignment: 5.0 pt (440), 4.5 pt (480), 3.5 pt (360), 0.0 in landscape.
    double sb_pm = s25u_ui_status_bar_portrait_dy(&pm, "");
    assert(approx(sb_pm, 5.0));
    // Verify exact 0.0 pt vertical alignment: native status bar cy (32.335) - 5.0 == enlarged island cy (27.335).
    assert(approx(32.335 - sb_pm, (mapped_top + mapped_bot) * 0.5));
    assert(approx(s25u_ui_status_bar_portrait_dy(&qhd, ""), 4.5));
    assert(approx(s25u_ui_status_bar_portrait_dy(&fhd, ""), 3.5));
    assert(approx(s25u_ui_status_bar_portrait_dy(&land, "oneios-s25u-sb-dy=6"), 0.0));
    assert(approx(s25u_ui_status_bar_portrait_dy(&pm, "oneios-s25u-sb-dy=6.25"), 6.25));
    assert(approx(s25u_ui_status_bar_portrait_dy(&pm, "oneios-s25u-sb-dy=12"), 5.0));
    assert(approx(s25u_ui_status_bar_portrait_dy(NULL, ""), 0.0));
}

int main(void) {
    test_bootarg_gates();
    test_process_roles();
    test_qhd_portrait_geometry();
    test_pm_dpi_geometry();
    test_fhd_fallback_and_landscape();
    test_pill_override_and_clamping();
    test_unrecognized_screen_inert();
    test_strip_ampm();
    test_overlay_visibility();
    test_jindo_dy_and_fallback_clock_collision();
    test_dock_item_clamping();
    test_island_rect_and_corner_radius();
    test_enlarged_aperture_transform_and_status_bar();
    printf("s25u-ui geometry tests: all checks passed\n");
    return 0;
}
