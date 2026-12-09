// Host test of the helper's choice among the panel's modes (OneiOSDisplay.pick): the native mode is the largest
// the panel has, at its highest rate, whatever mode One UI left active. Run by `make test`.
public final class TestModes {
    private static int checks, failures;

    private static void check(boolean ok, String what) {
        checks++;
        if (!ok) { failures++; System.out.println("FAIL " + what); }
    }

    // Stand-ins for DesiredDisplayModeSpecs and the SurfaceControl / DisplayControl of two Android releases.
    public static final class FakeSpecs {
        public Object displayToken;
    }

    static final class Android16 {
        static int calls;

        static boolean setDesiredDisplayModeSpecs(Object token, FakeSpecs specs) {
            calls++;
            return true;
        }
    }

    static final class Android17 {
        static FakeSpecs[] got;

        static boolean setDesiredDisplayModeSpecs(Object token, FakeSpecs[] specs) {
            got = specs;
            return true;
        }
    }

    public static final class FakeRect {
        public final int left, top, right, bottom, width, height;

        public FakeRect(int left, int top, int right, int bottom) {
            this.left = left;
            this.top = top;
            this.right = right;
            this.bottom = bottom;
            this.width = right - left;
            this.height = bottom - top;
        }

        @Override
        public String toString() {
            return left + "," + top + "," + right + "," + bottom;
        }
    }

    public static class Android16Transaction {
        final java.util.List<String> calls = new java.util.ArrayList<>();
        public void setDisplayProjection(Object token, int rotation, FakeRect source, FakeRect destination) {
            calls.add("projection:" + source.width + "x" + source.height);
        }
        public void apply() {
            calls.add("apply");
        }
    }

    public static final class Samsung17Transaction extends Android16Transaction {
        public void startChangeResolution(Object token, boolean start) {
            calls.add("change:" + start);
        }
        public void setDisplaySize(Object token, int width, int height) {
            calls.add("size:" + width + "x" + height);
        }
    }

    private static void checkResolutionTransactions() throws Exception {
        Object token = new Object();
        Samsung17Transaction samsung = new Samsung17Transaction();
        Class<?> tx = Samsung17Transaction.class;
        check(OneiOSDisplay.signalResolutionChange(tx, Object.class, samsung, token, true), "Samsung resolution signal");
        OneiOSDisplay.applyProjection(tx, Object.class, FakeRect.class, samsung, token, 1440, 3120, true);
        check(OneiOSDisplay.signalResolutionChange(tx, Object.class, samsung, token, false), "Samsung resolution clear");
        OneiOSDisplay.applyProjection(tx, Object.class, FakeRect.class, samsung, token, 1080, 2340, true);
        check(samsung.calls.equals(java.util.List.of("change:true", "apply", "size:1440x3120", "projection:1440x3120", "apply",
            "change:false", "apply", "size:1080x2340", "projection:1080x2340", "apply")),
            "Samsung native-size staging and fallback restore both size and projection");
        Android16Transaction older = new Android16Transaction();
        check(!OneiOSDisplay.signalResolutionChange(Android16Transaction.class, Object.class, older, token, true),
            "no Samsung method: preserve the existing display path");
        OneiOSDisplay.applyProjection(Android16Transaction.class, Object.class, FakeRect.class, older, token, 1080, 2340, true);
        check(older.calls.equals(java.util.List.of("projection:1080x2340", "apply")), "projection still works without a size setter");
        samsung.calls.clear();
        OneiOSDisplay.applyProjection(tx, Object.class, FakeRect.class, samsung, token, 1080, 2340, false);
        check(samsung.calls.equals(java.util.List.of("projection:1080x2340", "apply")), "normal projection does not change display size");
    }

    private static void checkModeHandoff() throws Exception {
        // An S24-like HD+ start; a republished list briefly shows only HD+, then recovers its full native mode.
        int[] target = OneiOSDisplay.pick(new int[]{6, 2}, new int[]{720, 1440}, new int[]{1560, 3120},
            new int[]{120, 120}, 6);
        int[] restricted = OneiOSDisplay.pick(new int[]{6}, new int[]{720}, new int[]{1560}, new int[]{120}, 6);
        int[] selected = OneiOSDisplay.pick(new int[]{6, 2}, new int[]{720, 1440}, new int[]{1560, 3120},
            new int[]{120, 120}, 2);
        int[] calls = {0};
        int[] finalMode = OneiOSDisplay.awaitMode(() -> {
            switch (++calls[0]) {
                case 1: return restricted;
                case 2: throw new IllegalStateException("active ID missing during mode publication");
                default: return selected;
            }
        }, target, target, 4, () -> {});
        check(finalMode == selected && calls[0] == 3, "HD+ is not a false success; retry a transient read and confirm QHD+");
        check(OneiOSDisplay.takeoverLine(restricted, target, true, false).contains("id 2) is not active"),
            "fallback logs the originally requested mode, not the reduced list's largest mode");

        // A different panel: confirm its advertised native mode, never substitute Samsung dimensions.
        int[] mid = OneiOSDisplay.pick(new int[]{10, 11}, new int[]{1080, 1260}, new int[]{2400, 2800},
            new int[]{90, 90}, 10);
        int[] nativeOther = OneiOSDisplay.pick(new int[]{10, 11}, new int[]{1080, 1260}, new int[]{2400, 2800},
            new int[]{90, 90}, 11);
        check(OneiOSDisplay.awaitMode(() -> nativeOther, mid, mid, 2, () -> {}) == nativeOther,
            "1260x2800 is honored on a different phone");
        calls[0] = 0;
        check(OneiOSDisplay.awaitMode(() -> { calls[0]++; return restricted; }, target, target, 2, () -> {}) == restricted
                && calls[0] == 2, "refused transition is bounded and reports the valid active geometry");

        // An already-native physical mode can still have an HD+ logical grid. Synchronize both from
        // the confirmed physical size, regardless of whether the optional vendor signal ran.
        Samsung17Transaction tx = new Samsung17Transaction();
        OneiOSDisplay.applyProjection(Samsung17Transaction.class, Object.class, FakeRect.class,
            tx, new Object(), finalMode[0], finalMode[1], true);
        check(tx.calls.equals(java.util.List.of("size:1440x3120", "projection:1440x3120", "apply")),
            "always synchronize size and projection to the confirmed panel dimensions");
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
        testS25UltraPick();
        testApplyModeSpecs();
        testNativeMode();
        // setDesiredDisplayModeSpecs' fallbacks (Android 17 / One UI 9: an array of specs with displayToken set)
        try {
            Object token = new Object();
            FakeSpecs specs = new FakeSpecs();
            String[] via = new String[1];
            Object set = OneiOSDisplay.setModeSpecsFallback(new Class<?>[]{Android17.class}, Object.class, token, specs, via);
            check("Android17.setDesiredDisplayModeSpecs(2 args, array)".equals(via[0]) && Boolean.TRUE.equals(set)
                  && Android17.got != null && Android17.got.length == 1 && Android17.got[0] == specs && specs.displayToken == token,
                  "Android 17: the array overload, displayToken set");
            FakeSpecs older = new FakeSpecs();
            via[0] = null;
            set = OneiOSDisplay.setModeSpecsFallback(new Class<?>[]{null, Android16.class, Android17.class}, Object.class, token, older, via);
            check("Android16.setDesiredDisplayModeSpecs(2 args)".equals(via[0]) && Boolean.TRUE.equals(set) && Android16.calls == 1
                  && older.displayToken == null, "a (token, specs) overload first, displayToken untouched");
            via[0] = null;
            set = OneiOSDisplay.setModeSpecsFallback(new Class<?>[]{String.class}, Object.class, token, new FakeSpecs(), via);
            check(via[0] == null && set == null, "no overload: nothing called");
            checkResolutionTransactions(); checkModeHandoff();
        } catch (Exception e) {
            check(false, "display transaction test threw " + e);
        }
        System.out.println("display mode tests: " + checks + " checks, " + failures + " failed");
        System.exit(failures == 0 ? 0 : 1);
    }

    private static void testS25UltraPick() {
        // S25 Ultra SurfaceControl.DynamicDisplayInfo uses 0-based SurfaceFlinger mode ids (id 0 = 1440x3120 @ 120 Hz,
        // id 7 = 1080x2340 @ 120 Hz, id 14 = 720x1560 @ 120 Hz).
        int[] ids = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20};
        int[] rates = {120, 80, 60, 48, 30, 24, 10};
        int[] w = new int[21], h = new int[21], hz = new int[21];
        int[] widths = {1440, 1080, 720}, heights = {3120, 2340, 1560};
        for (int g = 0; g < 3; g++) {
            for (int r = 0; r < 7; r++) {
                int idx = g * 7 + r;
                w[idx] = widths[g];
                h[idx] = heights[g];
                hz[idx] = rates[r];
            }
        }
        int[] p = OneiOSDisplay.pick(ids, w, h, hz, 7);
        check(p != null && p[0] == 1080 && p[1] == 2340 && p[2] == 120 && p[7] == 7,
                "S25U active 1080x2340 mode id 7");
        check(p != null && p[3] == 1440 && p[4] == 3120 && p[5] == 120 && p[6] == 0 && !OneiOSDisplay.isNative(p),
                "S25U native 1440x3120 @ 120 Hz has mode id 0");
        p = OneiOSDisplay.pick(ids, w, h, hz, 0);
        check(p != null && p[7] == 0 && OneiOSDisplay.isNative(p),
                "S25U active mode id 0 is native");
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
        static Object lastApplyToken;
        static ArraySpecs lastSpecs;

        public static boolean setDesiredDisplayModeSpecs(String applyToken, ArraySpecs[] specs) {
            if (applyToken == null || specs == null || specs.length != 1 || specs[0] == null || specs[0].displayToken == null) {
                return false;
            }
            lastApplyToken = applyToken;
            lastSpecs = specs[0];
            return true;
        }
    }

    public static final class TxWithDefaultToken {
        public static String getDefaultApplyToken() {
            return "apply-17";
        }
    }

    public static final class TxWithoutApplyToken {
    }

    public static final class TxNullApplyToken {
        public static String getDefaultApplyToken() {
            return null;
        }
    }

    public static final class TxThrowingApplyToken {
        public static String getDefaultApplyToken() {
            throw new IllegalStateException("unavailable");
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
            boolean viaArray = OneiOSDisplay.applyModeSpecs(LegacySc.class, TxWithDefaultToken.class, String.class, "disp-0", legacy);
            check(!viaArray && "disp-0".equals(LegacySc.lastToken) && LegacySc.lastSpecs == legacy,
                    "legacy single-specs DesiredDisplayModeSpecs overload stays identical");

            ArraySpecs arrSpecs = new ArraySpecs();
            arrSpecs.defaultMode = 0;
            viaArray = OneiOSDisplay.applyModeSpecs(ArraySc.class, TxWithDefaultToken.class, String.class, "disp-17", arrSpecs);
            check(viaArray && "apply-17".equals(ArraySc.lastApplyToken) && ArraySc.lastSpecs == arrSpecs
                    && "disp-17".equals(arrSpecs.displayToken),
                    "Android 17 DesiredDisplayModeSpecs[] passes defaultApplyToken as arg 0 and sets displayToken");

            ArraySpecs noMethodSpecs = new ArraySpecs();
            viaArray = OneiOSDisplay.applyModeSpecs(ArraySc.class, TxWithoutApplyToken.class, String.class, "disp-17-nomethod", noMethodSpecs);
            check(viaArray && "disp-17-nomethod".equals(ArraySc.lastApplyToken)
                    && "disp-17-nomethod".equals(noMethodSpecs.displayToken),
                    "Android 17 falls back to display token when getDefaultApplyToken is absent");

            ArraySpecs nullTokenSpecs = new ArraySpecs();
            viaArray = OneiOSDisplay.applyModeSpecs(ArraySc.class, TxNullApplyToken.class, String.class, "disp-17-nulltok", nullTokenSpecs);
            check(viaArray && "disp-17-nulltok".equals(ArraySc.lastApplyToken)
                    && "disp-17-nulltok".equals(nullTokenSpecs.displayToken),
                    "Android 17 falls back to display token when getDefaultApplyToken returns null");

            ArraySpecs throwingTokenSpecs = new ArraySpecs();
            viaArray = OneiOSDisplay.applyModeSpecs(ArraySc.class, TxThrowingApplyToken.class, String.class, "disp-17-throw", throwingTokenSpecs);
            check(viaArray && "disp-17-throw".equals(ArraySc.lastApplyToken)
                    && "disp-17-throw".equals(throwingTokenSpecs.displayToken),
                    "Android 17 falls back to display token when getDefaultApplyToken throws");

            ArraySpecs nullTxSpecs = new ArraySpecs();
            viaArray = OneiOSDisplay.applyModeSpecs(ArraySc.class, String.class, "disp-17-nulltx", nullTxSpecs);
            check(viaArray && "disp-17-nulltx".equals(ArraySc.lastApplyToken)
                    && "disp-17-nulltx".equals(nullTxSpecs.displayToken),
                    "4-arg applyModeSpecs with null TX falls back to display token without NPE");

            ArraySpecs oneArgSpecs = new ArraySpecs();
            oneArgSpecs.defaultMode = 0;
            viaArray = OneiOSDisplay.applyModeSpecs(SingleArgArraySc.class, String.class, "disp-17-1arg", oneArgSpecs);
            check(viaArray && SingleArgArraySc.lastSpecs == oneArgSpecs
                    && "disp-17-1arg".equals(oneArgSpecs.displayToken),
                    "Android 17 single-arg DesiredDisplayModeSpecs[] overload sets displayToken");

            boolean refused = false;
            try {
                OneiOSDisplay.applyModeSpecs(RefusingArraySc.class, TxWithDefaultToken.class, String.class, "disp-17", new ArraySpecs());
            } catch (IllegalStateException expected) {
                refused = true;
            }
            check(refused, "SurfaceFlinger returning false throws IllegalStateException");
        } catch (Throwable t) {
            t.printStackTrace();
            check(false, "applyModeSpecs threw unexpectedly: " + t);
        }
    }

    public static final class NativeRange {
        public float min;
        public float max;

        NativeRange(float min, float max) {
            this.min = min;
            this.max = max;
        }
    }

    public static final class NativeRanges {
        public NativeRange physical = new NativeRange(60f, 60f);
        public NativeRange render = new NativeRange(60f, 60f);
    }

    public static final class NativeArraySpecs {
        public String displayToken;
        public int defaultMode = 7;
        public boolean allowGroupSwitching = false;
        public NativeRanges primaryRanges = new NativeRanges();
        public NativeRanges appRequestRanges = new NativeRanges();
    }

    public static final class NativeLegacySpecs {
        public int defaultMode = 5;
        public boolean allowGroupSwitching = false;
        public NativeRanges primaryRanges = new NativeRanges();
        public NativeRanges appRequestRanges = new NativeRanges();
    }

    public static final class NativeTx {
        static final java.util.List<String> events = new java.util.ArrayList<>();
        int applied;

        public static String getDefaultApplyToken() {
            return "apply-17";
        }

        public void apply() {
            applied++;
            events.add("transaction.apply");
        }
    }

    public static final class NativeTxWithProj {
        static final java.util.List<String> events = new java.util.ArrayList<>();
        int applied;
        FakeRect lastLayerStackRect;
        FakeRect lastDisplayRect;

        public static String getDefaultApplyToken() {
            return "apply-17";
        }

        public void setDisplayProjection(String token, int orientation, FakeRect layerStackRect, FakeRect displayRect) {
            lastLayerStackRect = layerStackRect;
            lastDisplayRect = displayRect;
            events.add("setDisplayProjection:" + token + ":" + orientation + ":" + layerStackRect + ":" + displayRect);
        }

        public void apply() {
            applied++;
            events.add("transaction.apply");
        }
    }

    public static final class NativeTxSamsung17 {
        static final java.util.List<String> events = new java.util.ArrayList<>();
        int applied;

        public static String getDefaultApplyToken() {
            return "apply-17";
        }

        public NativeTxSamsung17 startChangeResolution(String token, boolean enable) {
            events.add("startChangeResolution:" + token + ":" + enable);
            return this;
        }

        public NativeTxSamsung17 setDisplaySize(String token, int width, int height) {
            events.add("setDisplaySize:" + token + ":" + width + ":" + height);
            return this;
        }

        public NativeTxSamsung17 setDisplayProjection(String token, int orientation, FakeRect layerStackRect, FakeRect displayRect) {
            events.add("setDisplayProjection:" + token + ":" + orientation + ":" + layerStackRect + ":" + displayRect);
            return this;
        }

        public void apply() {
            applied++;
            events.add("transaction.apply");
        }
    }

    public static final class SamsungArraySc {
        static final NativeArraySpecs current = new NativeArraySpecs();

        public static NativeArraySpecs getDesiredDisplayModeSpecs(String token) {
            return current;
        }

        public static boolean setDesiredDisplayModeSpecs(String applyToken, NativeArraySpecs[] specs) {
            NativeTxSamsung17.events.add("setDesiredDisplayModeSpecs");
            return true;
        }
    }

    public static final class NativeArraySc {
        static final NativeArraySpecs current = new NativeArraySpecs();
        static String lastApplyToken;
        static NativeArraySpecs lastSpecs;

        public static NativeArraySpecs getDesiredDisplayModeSpecs(String token) {
            return current;
        }

        public static boolean setDesiredDisplayModeSpecs(String applyToken, NativeArraySpecs[] specs) {
            NativeTx.events.add("setDesiredDisplayModeSpecs");
            lastApplyToken = applyToken;
            lastSpecs = specs[0];
            return true;
        }
    }

    public static final class NativeLegacySc {
        static final NativeLegacySpecs current = new NativeLegacySpecs();
        static String lastToken;
        static NativeLegacySpecs lastSpecs;

        public static NativeLegacySpecs getDesiredDisplayModeSpecs(String token) {
            return current;
        }

        public static boolean setDesiredDisplayModeSpecs(String token, NativeLegacySpecs specs) {
            NativeTx.events.add("setDesiredDisplayModeSpecs");
            lastToken = token;
            lastSpecs = specs;
            return true;
        }
    }

    private static void testNativeMode() {
        NativeTx.events.clear();
        NativeTx tx = new NativeTx();
        boolean ok = OneiOSDisplay.nativeMode(NativeArraySc.class, NativeTx.class, String.class, tx, "disp-17", 0, 120);
        check(ok && NativeArraySc.lastSpecs == NativeArraySc.current, "nativeMode Android 17 succeeds");
        check("apply-17".equals(NativeArraySc.lastApplyToken) && "disp-17".equals(NativeArraySc.current.displayToken),
                "nativeMode Android 17 passes defaultApplyToken and sets specs.displayToken");
        check(NativeArraySc.current.defaultMode == 0 && NativeArraySc.current.allowGroupSwitching
                && NativeArraySc.current.primaryRanges.physical.min == 0f
                && NativeArraySc.current.primaryRanges.physical.max == 120f
                && NativeArraySc.current.primaryRanges.render.min == 0f
                && NativeArraySc.current.primaryRanges.render.max == 120f
                && NativeArraySc.current.appRequestRanges.physical.min == 0f
                && NativeArraySc.current.appRequestRanges.physical.max == 120f
                && NativeArraySc.current.appRequestRanges.render.min == 0f
                && NativeArraySc.current.appRequestRanges.render.max == 120f,
                "nativeMode Android 17 sets defaultMode=0, allowGroupSwitching=true, and 0..120 ranges");
        check(tx.applied == 1 && NativeTx.events.size() == 2
                && "setDesiredDisplayModeSpecs".equals(NativeTx.events.get(0))
                && "transaction.apply".equals(NativeTx.events.get(1)),
                "nativeMode calls transaction.apply() after setDesiredDisplayModeSpecs");

        NativeTx.events.clear();
        NativeTx legacyTx = new NativeTx();
        ok = OneiOSDisplay.nativeMode(NativeLegacySc.class, NativeTx.class, String.class, legacyTx, "disp-0", 2, 120);
        check(ok && "disp-0".equals(NativeLegacySc.lastToken) && NativeLegacySc.lastSpecs == NativeLegacySc.current
                && NativeLegacySc.current.defaultMode == 2 && NativeLegacySc.current.allowGroupSwitching
                && legacyTx.applied == 1,
                "nativeMode Android 11-16 legacy path preserved");

        // Pre-staged native 1440x3120 projection alongside Android 17 setDesiredDisplayModeSpecs before tx.apply().
        NativeTxWithProj.events.clear();
        NativeTxWithProj projTx = new NativeTxWithProj();
        ok = OneiOSDisplay.nativeMode(NativeArraySc.class, NativeTxWithProj.class, String.class, FakeRect.class,
                projTx, "disp-17", 0, 120, 1440, 3120);
        check(ok && projTx.applied == 1
                && projTx.lastLayerStackRect != null
                && "0,0,1440,3120".equals(projTx.lastLayerStackRect.toString())
                && "0,0,1440,3120".equals(projTx.lastDisplayRect.toString())
                && NativeTxWithProj.events.size() == 2
                && "setDisplayProjection:disp-17:0:0,0,1440,3120:0,0,1440,3120".equals(NativeTxWithProj.events.get(0))
                && "transaction.apply".equals(NativeTxWithProj.events.get(1)),
                "nativeMode pre-stages 1440x3120 setDisplayProjection before tx.apply()");

        // When !was=false (already native, projW=0/projH=0), setDisplayProjection is not pre-staged in nativeMode.
        NativeTxWithProj.events.clear();
        NativeTxWithProj noProjTx = new NativeTxWithProj();
        ok = OneiOSDisplay.nativeMode(NativeArraySc.class, NativeTxWithProj.class, String.class, FakeRect.class,
                noProjTx, "disp-17", 0, 120, 0, 0);
        check(ok && noProjTx.applied == 1 && NativeTxWithProj.events.size() == 1
                && "transaction.apply".equals(NativeTxWithProj.events.get(0)),
                "nativeMode skips pre-staged projection when already native");

        // Rollback helper cleanly resets projection back to active mode 1080x2340 if SF refused resolution switch.
        NativeTxWithProj.events.clear();
        boolean rolledBack = OneiOSDisplay.applyProjection(NativeTxWithProj.class, String.class, FakeRect.class,
                projTx, "disp-17", 1080, 2340);
        check(rolledBack && projTx.applied == 2
                && "0,0,1080,2340".equals(projTx.lastDisplayRect.toString())
                && NativeTxWithProj.events.size() == 2
                && "setDisplayProjection:disp-17:0:0,0,1080,2340:0,0,1080,2340".equals(NativeTxWithProj.events.get(0))
                && "transaction.apply".equals(NativeTxWithProj.events.get(1)),
                "applyProjection rolls back display projection to 1080x2340 cleanly");

        // Samsung Android 17 MultiResolution sequence: startChangeResolution(true) + apply() ->
        // setDesiredDisplayModeSpecs -> setDisplaySize(1440, 3120) -> setDisplayProjection(1440x3120) -> apply(),
        // followed by rollback applyProjection(1080x2340) + startChangeResolution(false).
        NativeTxSamsung17.events.clear();
        NativeTxSamsung17 samTx = new NativeTxSamsung17();
        ok = OneiOSDisplay.nativeMode(SamsungArraySc.class, NativeTxSamsung17.class, String.class, FakeRect.class,
                samTx, "disp-17", 0, 120, 1440, 3120);
        check(ok && samTx.applied == 2 && NativeTxSamsung17.events.size() == 6
                && "startChangeResolution:disp-17:true".equals(NativeTxSamsung17.events.get(0))
                && "transaction.apply".equals(NativeTxSamsung17.events.get(1))
                && "setDesiredDisplayModeSpecs".equals(NativeTxSamsung17.events.get(2))
                && "setDisplaySize:disp-17:1440:3120".equals(NativeTxSamsung17.events.get(3))
                && "setDisplayProjection:disp-17:0:0,0,1440,3120:0,0,1440,3120".equals(NativeTxSamsung17.events.get(4))
                && "transaction.apply".equals(NativeTxSamsung17.events.get(5)),
                "Samsung Android 17 nativeMode invokes startChangeResolution(true), setDisplaySize, and setDisplayProjection in order");

        NativeTxSamsung17.events.clear();
        boolean samRollback = OneiOSDisplay.applyProjection(NativeTxSamsung17.class, String.class, FakeRect.class,
                samTx, "disp-17", 1080, 2340);
        boolean samClear = OneiOSDisplay.setChangeResolution(NativeTxSamsung17.class, String.class, samTx, "disp-17", false);
        check(samRollback && samClear && samTx.applied == 4 && NativeTxSamsung17.events.size() == 5
                && "setDisplaySize:disp-17:1080:2340".equals(NativeTxSamsung17.events.get(0))
                && "setDisplayProjection:disp-17:0:0,0,1080,2340:0,0,1080,2340".equals(NativeTxSamsung17.events.get(1))
                && "transaction.apply".equals(NativeTxSamsung17.events.get(2))
                && "startChangeResolution:disp-17:false".equals(NativeTxSamsung17.events.get(3))
                && "transaction.apply".equals(NativeTxSamsung17.events.get(4)),
                "Samsung Android 17 rollback resets setDisplaySize + setDisplayProjection and clears startChangeResolution(false)");

        // Optional LTPO min-Hz lock (S25 Ultra ONEIOS_DISPLAY_MIN_HZ=120 / --min-hz 120): locks physical & render min
        // to 120f when 0 < minHz <= hz, and leaves out-of-range / invalid values falling back to 0f.
        NativeTx.events.clear();
        NativeTx minTx = new NativeTx();
        ok = OneiOSDisplay.nativeMode(NativeArraySc.class, NativeTx.class, String.class, null,
                minTx, "disp-17", 0, 120, 0, 0, 120);
        check(ok && NativeArraySc.current.primaryRanges.physical.min == 120f
                && NativeArraySc.current.primaryRanges.physical.max == 120f
                && NativeArraySc.current.primaryRanges.render.min == 120f
                && NativeArraySc.current.primaryRanges.render.max == 120f
                && NativeArraySc.current.appRequestRanges.physical.min == 120f
                && NativeArraySc.current.appRequestRanges.physical.max == 120f
                && NativeArraySc.current.appRequestRanges.render.min == 120f
                && NativeArraySc.current.appRequestRanges.render.max == 120f,
                "nativeMode with minHz=120 locks physical and render ranges to 120..120 Hz");

        NativeTx.events.clear();
        NativeTx invalidMinTx = new NativeTx();
        ok = OneiOSDisplay.nativeMode(NativeArraySc.class, NativeTx.class, String.class, null,
                invalidMinTx, "disp-17", 0, 120, 0, 0, 240);
        check(ok && NativeArraySc.current.primaryRanges.physical.min == 0f
                && NativeArraySc.current.primaryRanges.render.min == 0f
                && NativeArraySc.current.appRequestRanges.physical.min == 0f
                && NativeArraySc.current.appRequestRanges.render.min == 0f,
                "nativeMode ignores minHz > hz and keeps 0..120 Hz");
        check(OneiOSDisplay.parseMinHz("120") == 120
                && OneiOSDisplay.parseMinHz("0") == 0
                && OneiOSDisplay.parseMinHz("-5") == 0
                && OneiOSDisplay.parseMinHz("bad") == 0
                && OneiOSDisplay.parseMinHz(null) == 0,
                "parseMinHz validates positive integers cleanly");

        check(OneiOSDisplay.defaultMinHz("0", "SM-S938B", "pa3q") == 0
                && OneiOSDisplay.defaultMinHz("90", "SM-S928B", "e3q") == 90
                && OneiOSDisplay.defaultMinHz(null, "SM-S938B", "e3q") == 120
                && OneiOSDisplay.defaultMinHz("", "SM-S938U", "") == 120
                && OneiOSDisplay.defaultMinHz("", "custom", "pa3q") == 120
                && OneiOSDisplay.defaultMinHz(null, "SM-S928B", "e3q") == 0
                && OneiOSDisplay.defaultMinHz("", "", "") == 0
                && "".equals(OneiOSDisplay.readSystemProp("ro.product.model")),
                "defaultMinHz auto-locks 120 Hz on SM-S938*/pa3q unless env overrides, leaves S24U at 0, and readSystemProp is safe on host JVM");
    }
}
