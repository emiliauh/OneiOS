// Host test of the helper's choice among the panel's modes (OneiOSDisplay.pick): the native mode is the largest
// the panel has, at its highest rate, whatever mode One UI left active. Run by `make test`.
public final class TestModes {
    private static int checks, failures;

    private static void check(boolean ok, String what) {
        checks++;
        if (!ok) { failures++; System.out.println("FAIL " + what); }
    }

    public static void main(String[] args) {
        // the S24 Ultra's kind of list: three sizes, several rates each; One UI at FHD+ (id 5)
        int[] ids = {1, 2, 3, 4, 5, 6, 7}, w = {1440, 1440, 1440, 1080, 1080, 720, 1080}, h = {3120, 3120, 3120, 2340, 2340, 1560, 2340},
              hz = {60, 120, 24, 60, 120, 120, 24};
        int[] p = OneiOSDisplay.pick(ids, w, h, hz, 5);
        check(p != null && p[0] == 1080 && p[1] == 2340 && p[2] == 120, "the active mode and its highest rate");
        check(p != null && p[3] == 1440 && p[4] == 3120 && p[5] == 120 && p[6] == 2, "the native mode at 120 Hz, by id");
        p = OneiOSDisplay.pick(ids, w, h, hz, 3);
        check(p != null && p[0] == 1440 && p[1] == 3120 && p[2] == 120 && p[6] == 2, "active at 24 Hz: same size, the 120 Hz mode");
        check(OneiOSDisplay.pick(ids, w, h, hz, 9) == null, "no active mode");
        p = OneiOSDisplay.pick(new int[]{4}, new int[]{1080}, new int[]{2340}, new int[]{60}, 4);
        check(p != null && p[3] == 1080 && p[4] == 2340 && p[5] == 60 && p[6] == 4, "one mode is its own native");
        check(p != null && p[7] == 4 && OneiOSDisplay.isNative(p), "one mode: active id, native");
        // the active mode's id: FHD+ is not native; 1440x3120 at 60 Hz (id 1) is the native size but not the native mode
        p = OneiOSDisplay.pick(ids, w, h, hz, 5);
        check(p != null && p[7] == 5 && !OneiOSDisplay.isNative(p), "FHD+ active: id 5, not native");
        p = OneiOSDisplay.pick(ids, w, h, hz, 1);
        check(p != null && p[7] == 1 && p[0] == 1440 && p[1] == 3120 && !OneiOSDisplay.isNative(p), "native size at 60 Hz: another mode");
        p = OneiOSDisplay.pick(ids, w, h, hz, 2);
        check(p != null && p[7] == 2 && OneiOSDisplay.isNative(p), "the native mode active");
        // the takeover's line (the request is made in every takeover; Motion smoothness Standard leaves id 2 with 60 Hz ranges)
        check(OneiOSDisplay.takeoverLine(p, true, true).equals("the panel is in its native mode 1440x3120 (mode id 2), refresh ranges open to 120 Hz"
              + " (it was already in that mode: only the ranges were asked for)"), "already native: only the ranges");
        check(OneiOSDisplay.takeoverLine(p, true, false).equals("the panel is in its native mode 1440x3120 (mode id 2), refresh ranges open to 120 Hz"),
              "switched to native");
        p = OneiOSDisplay.pick(ids, w, h, hz, 1);
        check(OneiOSDisplay.takeoverLine(p, true, false).equals("the native mode (id 2) is not active after 1 s: the panel stays at 1440x3120 (mode id 1);"
              + " the frame is shown 1:1"), "same size, another mode: not scaled");
        p = OneiOSDisplay.pick(ids, w, h, hz, 5);
        check(OneiOSDisplay.takeoverLine(p, false, false).equals("the native mode was not asked for: the panel stays at 1080x2340 (mode id 5);"
              + " the guest's frame is scaled to it"), "refused at FHD+: scaled");
        // the layer's buffers for the hello's formats, and --dataspace's names (src/xhd/mod.rs has the same values)
        check(OneiOSDisplay.bufferFormat(1, 5) == 5 && OneiOSDisplay.bufferFormat(1, 2) == 2, "8-bit frames: B,G,R,A, or R,G,B,X when asked");
        check(OneiOSDisplay.bufferFormat(2, 2) == 22 && OneiOSDisplay.bufferFormat(2, 5) == 22, "half-float frames: RGBA_FP16 whatever --format says");
        check(OneiOSDisplay.bufferFormat(3, 5) == 0, "an unknown frame format: no buffer");
        check(OneiOSDisplay.dataspace("auto") == -1 && OneiOSDisplay.dataspace("srgb") == 142671872 && OneiOSDisplay.dataspace("p3") == 143261696
              && OneiOSDisplay.dataspace("scrgb-linear") == 406913024 && OneiOSDisplay.dataspace("rec709") == -2, "dataspace names");
        check(OneiOSDisplay.colourModeName(9).equals("DISPLAY_P3") && OneiOSDisplay.colourModeName(0).equals("NATIVE")
              && OneiOSDisplay.colourModeName(42).equals("42"), "colour mode names");
        testApplyModeSpecs();
        System.out.println("display mode tests: " + checks + " checks, " + failures + " failed");
        System.exit(failures == 0 ? 0 : 1);
    }

    public static final class LegacySpecs {
        public int defaultMode;
    }

    public static final class ArraySpecs {
        public String displayToken;
        public int defaultMode;
    }

    public static final class LegacySc {
        static Object lastToken;
        static LegacySpecs lastSpecs;

        public static boolean setDesiredDisplayModeSpecs(String token, LegacySpecs specs) {
            lastToken = token;
            lastSpecs = specs;
            return true;
        }
    }

    public static final class ArraySc {
        static Object lastToken;
        static ArraySpecs lastSpecs;

        public static boolean setDesiredDisplayModeSpecs(String token, ArraySpecs[] specs) {
            if (specs == null || specs.length != 1 || specs[0] == null || specs[0].displayToken == null) {
                return false;
            }
            lastToken = token;
            lastSpecs = specs[0];
            return specs[0].displayToken.equals(token);
        }
    }

    public static final class RefusingArraySc {
        public static boolean setDesiredDisplayModeSpecs(String token, ArraySpecs[] specs) {
            return false;
        }
    }

    public static final class SingleArgArraySc {
        static ArraySpecs lastSpecs;

        public static boolean setDesiredDisplayModeSpecs(ArraySpecs[] specs) {
            if (specs == null || specs.length != 1 || specs[0] == null || specs[0].displayToken == null) {
                return false;
            }
            lastSpecs = specs[0];
            return "disp-17-1arg".equals(specs[0].displayToken);
        }
    }

    private static void testApplyModeSpecs() {
        try {
            LegacySpecs legacy = new LegacySpecs();
            legacy.defaultMode = 2;
            boolean viaArray = OneiOSDisplay.applyModeSpecs(LegacySc.class, String.class, "disp-0", legacy);
            check(!viaArray && "disp-0".equals(LegacySc.lastToken) && LegacySc.lastSpecs == legacy,
                    "legacy single-specs DesiredDisplayModeSpecs overload");

            ArraySpecs arrSpecs = new ArraySpecs();
            arrSpecs.defaultMode = 0;
            viaArray = OneiOSDisplay.applyModeSpecs(ArraySc.class, String.class, "disp-17", arrSpecs);
            check(viaArray && "disp-17".equals(ArraySc.lastToken) && ArraySc.lastSpecs == arrSpecs
                    && "disp-17".equals(arrSpecs.displayToken),
                    "Android 17 DesiredDisplayModeSpecs[] overload sets displayToken");

            ArraySpecs oneArgSpecs = new ArraySpecs();
            oneArgSpecs.defaultMode = 0;
            viaArray = OneiOSDisplay.applyModeSpecs(SingleArgArraySc.class, String.class, "disp-17-1arg", oneArgSpecs);
            check(viaArray && SingleArgArraySc.lastSpecs == oneArgSpecs
                    && "disp-17-1arg".equals(oneArgSpecs.displayToken),
                    "Android 17 single-arg DesiredDisplayModeSpecs[] overload sets displayToken");

            boolean refused = false;
            try {
                OneiOSDisplay.applyModeSpecs(RefusingArraySc.class, String.class, "disp-17", new ArraySpecs());
            } catch (IllegalStateException expected) {
                refused = true;
            }
            check(refused, "SurfaceFlinger returning false throws IllegalStateException");
        } catch (Throwable t) {
            t.printStackTrace();
            check(false, "applyModeSpecs threw unexpectedly: " + t);
        }
    }
}
