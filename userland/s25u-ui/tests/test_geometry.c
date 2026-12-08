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
}

static void test_process_roles(void) {
    assert(s25u_ui_process_role(NULL) == S25U_ROLE_NONE);
    assert(s25u_ui_process_role("") == S25U_ROLE_NONE);
    assert(s25u_ui_process_role("backboardd") == S25U_ROLE_NONE);
    assert(s25u_ui_process_role("mediaserverd") == S25U_ROLE_NONE);
    assert(s25u_ui_process_role("SpringBoard") == S25U_ROLE_SPRINGBOARD);
    assert(s25u_ui_process_role("Preferences") == S25U_ROLE_UI_APP);
    assert(s25u_ui_process_role("WidgetRenderer_Default") == S25U_ROLE_UI_APP);
}

static void test_qhd_portrait_geometry(void) {
    s25u_ui_layout_t l = s25u_ui_compute_layout(480.0, 1040.0, 3.0, "oneios-s25u-ui=1");
    assert(l.valid);
    assert(l.show_island);
    assert(approx(l.corner_radius, 19.0));
    assert(approx(l.punch_hole.x, 228.5));
    assert(approx(l.punch_hole.y, 11.0));
    assert(approx(l.punch_hole.w, 23.0));
    assert(approx(l.punch_hole.h, 23.0));
    assert(approx(l.island_pill.x, 177.0));
    assert(approx(l.island_pill.y, 8.0));
    assert(approx(l.island_pill.w, 126.0));
    assert(approx(l.island_pill.h, 37.0));
    assert(approx(l.island_corner_radius, 18.5));
    // Island pill strictly encloses physical camera hole + ring on every side.
    assert(l.island_pill.x < l.punch_hole.x);
    assert(l.island_pill.y < l.punch_hole.y);
    assert(l.island_pill.x + l.island_pill.w > l.punch_hole.x + l.punch_hole.w);
    assert(l.island_pill.y + l.island_pill.h > l.punch_hole.y + l.punch_hole.h);
    // Symmetric ears with >= 150 pt each for left clock and right icons.
    assert(l.left_ear.w >= 150.0);
    assert(approx(l.left_ear.w, l.right_ear.w));
    assert(l.left_ear.x + l.left_ear.w < l.island_pill.x);
    assert(l.right_ear.x > l.island_pill.x + l.island_pill.w);
    assert(approx(l.safe_area.top, 54.0));
    assert(approx(l.safe_area.bottom, 26.0));
    assert(approx(l.safe_area.left, 0.0));
    assert(approx(l.safe_area.right, 0.0));
}

static void test_fhd_fallback_and_landscape(void) {
    s25u_ui_layout_t fhd = s25u_ui_compute_layout(360.0, 780.0, 3.0, "oneios-s25u-ui=1");
    assert(fhd.valid);
    assert(fhd.show_island);
    assert(approx(fhd.corner_radius, 14.0));
    assert(fhd.island_pill.y < fhd.punch_hole.y);
    assert(fhd.island_pill.y + fhd.island_pill.h > fhd.punch_hole.y + fhd.punch_hole.h);
    assert(fhd.left_ear.w >= 100.0);
    assert(approx(fhd.safe_area.top, 46.0));
    assert(approx(fhd.safe_area.bottom, 22.0));

    s25u_ui_layout_t land = s25u_ui_compute_layout(1040.0, 480.0, 3.0, "oneios-s25u-ui=1");
    assert(land.valid);
    assert(!land.show_island);
    assert(approx(land.safe_area.top, 0.0));
    assert(approx(land.safe_area.left, 46.0));
    assert(approx(land.safe_area.right, 46.0));
    assert(approx(land.safe_area.bottom, 21.0));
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

static void test_unrecognized_screen_inert(void) {
    // Non-S25U screen size (e.g. real iPhone 17 Pro Max 440x956) must yield valid=false so nothing overrides it.
    s25u_ui_layout_t v54 = s25u_ui_compute_layout(440.0, 956.0, 3.0, "oneios-s25u-ui=1");
    assert(!v54.valid);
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

    // Landscape disables both pill and clock.
    s25u_ui_overlay_visibility(false, false, false, false, false, &pill, &clock);
    assert(!pill && !clock);

    // Native SBSystemAperture suppresses fallback pill (never duplicate Dynamic Island).
    s25u_ui_overlay_visibility(true, true, true, false, false, &pill, &clock);
    assert(!pill && !clock);

    s25u_ui_overlay_visibility(true, true, false, false, false, &pill, &clock);
    assert(!pill && clock);

    // Cover Sheet / Lock Screen suppresses fallback clock even when SystemStatusUI omits left-ear time.
    s25u_ui_overlay_visibility(true, true, false, false, true, &pill, &clock);
    assert(!pill && !clock);

    s25u_ui_overlay_visibility(true, false, false, false, true, &pill, &clock);
    assert(pill && !clock);

    // Hidden status bar suppresses clock; absent native aperture allows fallback pill.
    s25u_ui_overlay_visibility(true, false, false, true, false, &pill, &clock);
    assert(pill && !clock);

    s25u_ui_overlay_visibility(true, false, false, false, false, &pill, &clock);
    assert(pill && clock);

    // NULL output pointers are guarded.
    s25u_ui_overlay_visibility(true, false, false, false, false, &pill, NULL);
    assert(pill);
    s25u_ui_overlay_visibility(true, true, false, false, false, NULL, &clock);
    assert(clock);
    s25u_ui_overlay_visibility(true, false, false, false, false, NULL, NULL);
}

int main(void) {
    test_bootarg_gates();
    test_process_roles();
    test_qhd_portrait_geometry();
    test_fhd_fallback_and_landscape();
    test_pill_override_and_clamping();
    test_unrecognized_screen_inert();
    test_strip_ampm();
    test_overlay_visibility();
    printf("s25u-ui geometry tests: all checks passed\n");
    return 0;
}
