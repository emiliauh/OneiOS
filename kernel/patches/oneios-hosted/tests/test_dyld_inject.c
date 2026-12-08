/*
 * Host test of hosted 0128 (kernel/tests/host.sh extracts functions directly from
 * 0128-hosted-dyld-inject-multi.patch into extract.c).
 * Uses fork() per case because oneios_extra_inject_mask caches DT/marker/dylib probes
 * in function-local statics.
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define TUNABLE(type, name, arg, def) type name = (def)
#define TRUE 1
#define UIO_SYSSPACE 0
#define VNODE_LOOKUP_NOFOLLOW 0x01
#define NULLVP ((vnode_t)0)
#define CAST_USER_ADDR_T(p) ((uint64_t)(uintptr_t)(p))

typedef void *vnode_t;
typedef void *vfs_context_t;

struct image_params {
	char *ip_strings;
	char *ip_endargv;
	char *ip_strendp;
	int ip_argspace;
	int ip_envc;
	uint32_t ip_csflags;
};

static const char *g_leaf = NULL;
static bool g_dt_cell_ui = false;
static bool g_dt_s25u_ui = false;
static bool g_dt_cell_sms = false;
static bool g_dt_cell_voice = false;
static bool g_dt_gnss = false;
static bool g_dt_fairplay_stub = false;
static bool g_dt_bio = false;
static bool g_dt_anisette = false;
static const char *g_dt_anisette_url = NULL;
static const char *g_dt_anisette_client_info = NULL;
static int g_has_cell_marker = 0;
static int g_has_s25u_marker = 0;
static int g_has_sms_marker = 0;
static int g_has_voice_marker = 0;
static int g_has_gnss_marker = 0;
static int g_has_fairplay_marker = 0;
static int g_has_bio_marker = 0;
static int g_has_anisette_marker = 0;
static int g_has_cell_dylib = 0;
static int g_has_s25u_dylib = 0;
static int g_has_sms_dylib = 0;
static int g_has_voice_dylib = 0;
static int g_has_gnss_dylib = 0;
static int g_has_fairplay_dylib = 0;
static int g_has_bio_dylib = 0;
static int g_has_anisette_dylib = 0;
static int g_leaf_calls = 0;

static const char *
oneios_exec_leaf(struct image_params *imgp)
{
	g_leaf_calls++;
	(void)imgp;
	return g_leaf;
}

bool oneios_dt_xnuhost_flag(const char *prop);
bool
oneios_dt_xnuhost_flag(const char *prop)
{
	if (prop == NULL) {
		return false;
	}
	if (strcmp(prop, "cell-ui") == 0) {
		return g_dt_cell_ui;
	}
	if (strcmp(prop, "s25u-ui") == 0) {
		return g_dt_s25u_ui;
	}
	if (strcmp(prop, "cell-sms") == 0) {
		return g_dt_cell_sms;
	}
	if (strcmp(prop, "cell-voice") == 0) {
		return g_dt_cell_voice;
	}
	if (strcmp(prop, "gnss") == 0) {
		return g_dt_gnss;
	}
	if (strcmp(prop, "fairplay-stub") == 0) {
		return g_dt_fairplay_stub;
	}
	if (strcmp(prop, "bio") == 0) {
		return g_dt_bio;
	}
	if (strcmp(prop, "anisette") == 0) {
		return g_dt_anisette;
	}
	return false;
}

bool oneios_dt_xnuhost_str(const char *prop, char *out, size_t cap);
bool
oneios_dt_xnuhost_str(const char *prop, char *out, size_t cap)
{
	if (out != NULL && cap > 0) {
		out[0] = '\0';
	}
	if (prop == NULL || out == NULL || cap < 2) {
		return false;
	}
	const char *val = NULL;
	if (strcmp(prop, "anisette-url") == 0) {
		val = g_dt_anisette_url;
	} else if (strcmp(prop, "anisette-client-info") == 0) {
		val = g_dt_anisette_client_info;
	}
	if (val == NULL || val[0] == '\0') {
		return false;
	}
	size_t len = strlen(val);
	if (len >= cap) {
		return false;
	}
	for (size_t i = 0; i < len; ++i) {
		unsigned char c = (unsigned char)val[i];
		if (c < 0x20 || c > 0x7e) {
			return false;
		}
	}
	memcpy(out, val, len + 1);
	return true;
}

static vfs_context_t
vfs_context_current(void)
{
	return NULL;
}

static int
vnode_lookup(const char *path, int flags, vnode_t *vpp, vfs_context_t ctx)
{
	(void)flags;
	(void)ctx;
	if (strcmp(path, "/private/var/oneios/enabled/cellui") == 0 && g_has_cell_marker) {
		*vpp = (vnode_t)1;
		return 0;
	}
	if (strcmp(path, "/private/var/oneios/enabled/s25u-ui") == 0 && g_has_s25u_marker) {
		*vpp = (vnode_t)1;
		return 0;
	}
	if (strcmp(path, "/private/var/oneios/enabled/cellsms") == 0 && g_has_sms_marker) {
		*vpp = (vnode_t)1;
		return 0;
	}
	if (strcmp(path, "/private/var/oneios/enabled/cellvoice") == 0 && g_has_voice_marker) {
		*vpp = (vnode_t)1;
		return 0;
	}
	if (strcmp(path, "/private/var/oneios/enabled/gnss") == 0 && g_has_gnss_marker) {
		*vpp = (vnode_t)1;
		return 0;
	}
	if (strcmp(path, "/private/var/oneios/enabled/fairplay-stub") == 0 && g_has_fairplay_marker) {
		*vpp = (vnode_t)1;
		return 0;
	}
	if (strcmp(path, "/private/var/oneios/enabled/bio") == 0 && g_has_bio_marker) {
		*vpp = (vnode_t)1;
		return 0;
	}
	if (strcmp(path, "/private/var/oneios/enabled/anisette") == 0 && g_has_anisette_marker) {
		*vpp = (vnode_t)1;
		return 0;
	}
	if (strcmp(path, "/System/Library/Extensions/liboneios-cellui.dylib") == 0 && g_has_cell_dylib) {
		*vpp = (vnode_t)1;
		return 0;
	}
	if (strcmp(path, "/System/Library/Extensions/liboneios-s25u-ui.dylib") == 0 && g_has_s25u_dylib) {
		*vpp = (vnode_t)1;
		return 0;
	}
	if (strcmp(path, "/System/Library/Extensions/liboneios-cellsms.dylib") == 0 && g_has_sms_dylib) {
		*vpp = (vnode_t)1;
		return 0;
	}
	if (strcmp(path, "/System/Library/Extensions/liboneios-cellvoice.dylib") == 0 && g_has_voice_dylib) {
		*vpp = (vnode_t)1;
		return 0;
	}
	if (strcmp(path, "/System/Library/Extensions/liboneios-gnss.dylib") == 0 && g_has_gnss_dylib) {
		*vpp = (vnode_t)1;
		return 0;
	}
	if (strcmp(path, "/System/Library/Extensions/liboneios-fairplay.dylib") == 0 && g_has_fairplay_dylib) {
		*vpp = (vnode_t)1;
		return 0;
	}
	if (strcmp(path, "/System/Library/Extensions/liboneios-bio.dylib") == 0 && g_has_bio_dylib) {
		*vpp = (vnode_t)1;
		return 0;
	}
	if (strcmp(path, "/System/Library/Extensions/liboneios-anisette.dylib") == 0 && g_has_anisette_dylib) {
		*vpp = (vnode_t)1;
		return 0;
	}
	return ENOENT;
}

static void
vnode_put(vnode_t vp)
{
	(void)vp;
}

static char g_buf[4096];

static int
exec_add_user_string(struct image_params *imgp, uint64_t str, int seg, int trim)
{
	(void)seg;
	(void)trim;
	const char *s = (const char *)(uintptr_t)str;
	size_t len = strlen(s) + 1;
	if (imgp->ip_strendp + len > g_buf + sizeof(g_buf)) {
		return E2BIG;
	}
	memcpy(imgp->ip_strendp, s, len);
	imgp->ip_strendp += len;
	return 0;
}

static int g_print_calls = 0;
static char g_last_print[1024];
#define printf(...) do { \
	g_print_calls++; \
	snprintf(g_last_print, sizeof(g_last_print), __VA_ARGS__); \
} while (0)

#include "extract.c"
#undef printf

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

static void
init_imgp(struct image_params *imgp, const char *const *initial_env)
{
	memset(g_buf, 0, sizeof(g_buf));
	memset(imgp, 0, sizeof(*imgp));
	imgp->ip_strings = g_buf;
	imgp->ip_endargv = g_buf;
	char *p = g_buf;
	for (size_t i = 0; initial_env && initial_env[i]; ++i) {
		size_t n = strlen(initial_env[i]) + 1;
		memcpy(p, initial_env[i], n);
		p += n;
		imgp->ip_envc++;
	}
	imgp->ip_strendp = p;
	imgp->ip_argspace = 512;
}

static const char *
find_env(const struct image_params *imgp, const char *prefix)
{
	size_t plen = strlen(prefix);
	for (const char *s = imgp->ip_endargv; s < imgp->ip_strendp; s += strlen(s) + 1) {
		if (strncmp(s, prefix, plen) == 0) {
			return s;
		}
	}
	return NULL;
}

static int
count_env(const struct image_params *imgp, const char *prefix)
{
	int count = 0;
	size_t plen = strlen(prefix);
	for (const char *s = imgp->ip_endargv; s < imgp->ip_strendp; s += strlen(s) + 1) {
		if (strncmp(s, prefix, plen) == 0) {
			count++;
		}
	}
	return count;
}

static int
run_child(void (*fn)(void))
{
	pid_t pid = fork();
	if (pid < 0) {
		perror("fork");
		return 1;
	}
	if (pid == 0) {
		fn();
		_exit(failures != 0);
	}
	int st = 0;
	if (waitpid(pid, &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		return 1;
	}
	return 0;
}

static void
case_s24u_default_inert_even_with_dylibs(void)
{
	struct image_params imgp;
	init_imgp(&imgp, NULL);
	g_has_cell_dylib = 1;
	g_has_s25u_dylib = 1;
	g_has_sms_dylib = 1;
	g_has_voice_dylib = 1;
	g_has_gnss_dylib = 1;
	g_has_fairplay_dylib = 1;
	g_has_bio_dylib = 1;
	g_has_anisette_dylib = 1;
	const char *const targets[] = {
		"SpringBoard", "Preferences", "FTMInternal", "imagent", "MobileSMS",
		"callservicesd", "MobilePhone", "Maps", "InputUI", "locationd", "fairplayd.H2", "biometrickitd", "akd",
	};
	for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); ++i) {
		g_leaf = targets[i];
		CHECK(oneios_extra_inject_mask(&imgp) == 0);
	}
	CHECK(oneios_extra_enable_jobs(NULL) == NULL);
}

static void
case_kill_switches_before_leaf_read(void)
{
	struct image_params imgp;
	init_imgp(&imgp, NULL);
	oneios_cell_ui_arg = 0;
	oneios_s25u_ui_arg = 0;
	oneios_cell_sms_arg = 0;
	oneios_cell_voice_arg = 0;
	oneios_gnss_arg = 0;
	oneios_fairplay_stub_arg = 0;
	oneios_bio_arg = 0;
	oneios_anisette_arg = 0;
	g_dt_cell_ui = true;
	g_dt_s25u_ui = true;
	g_dt_cell_sms = true;
	g_dt_cell_voice = true;
	g_dt_gnss = true;
	g_dt_fairplay_stub = true;
	g_dt_bio = true;
	g_dt_anisette = true;
	g_has_cell_dylib = 1;
	g_has_s25u_dylib = 1;
	g_has_sms_dylib = 1;
	g_has_voice_dylib = 1;
	g_has_gnss_dylib = 1;
	g_has_fairplay_dylib = 1;
	g_has_bio_dylib = 1;
	g_has_anisette_dylib = 1;
	g_leaf = "SpringBoard";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "FTMInternal";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "imagent";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "callservicesd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "locationd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "fairplayd.H2";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "biometrickitd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "akd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	CHECK(g_leaf_calls == 0);
}

static void
case_missing_dylib_never_aborts_exec(void)
{
	struct image_params imgp;
	init_imgp(&imgp, NULL);
	g_dt_s25u_ui = true;
	g_dt_cell_ui = true;
	g_dt_cell_sms = true;
	g_dt_cell_voice = true;
	g_dt_gnss = true;
	g_dt_fairplay_stub = true;
	g_dt_bio = true;
	g_dt_anisette = true;
	g_has_cell_dylib = 0;
	g_has_s25u_dylib = 0;
	g_has_sms_dylib = 0;
	g_has_voice_dylib = 0;
	g_has_gnss_dylib = 0;
	g_has_fairplay_dylib = 0;
	g_has_bio_dylib = 0;
	g_has_anisette_dylib = 0;
	g_leaf = "SpringBoard";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "FTMInternal";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "imagent";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "callservicesd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "locationd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "fairplayd.H2";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "biometrickitd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "akd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
}

static void
case_dt_multi_colon_concat_and_prior_env(void)
{
	struct image_params imgp;
	const char *const initial[] = { "FOO=bar", "DYLD_INSERT_LIBRARIES=/tmp/first.dylib", NULL };
	init_imgp(&imgp, initial);
	g_dt_cell_ui = true;
	g_dt_s25u_ui = true;
	g_has_cell_dylib = 1;
	g_has_s25u_dylib = 1;
	g_leaf = "SpringBoard";

	unsigned mask = oneios_extra_inject_mask(&imgp);
	CHECK(mask == (ONEIOS_EXTRA_INJECT_CELL_UI | ONEIOS_EXTRA_INJECT_S25U_UI));
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8,
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/libhakios-mescal.dylib", mask) == 0);
	CHECK(count_env(&imgp, "DYLD_INSERT_LIBRARIES=") == 1);
	const char *val = find_env(&imgp, "DYLD_INSERT_LIBRARIES=");
	CHECK(val != NULL && strcmp(val,
	    "DYLD_INSERT_LIBRARIES=/tmp/first.dylib:/System/Library/Extensions/libhakios-mescal.dylib:"
	    "/System/Library/Extensions/liboneios-cellui.dylib:/System/Library/Extensions/liboneios-s25u-ui.dylib") == 0);
	CHECK(find_env(&imgp, "ONEIOS_PRIOR_DYLD_INS=/tmp/first.dylib") != NULL);
	CHECK(find_env(&imgp, "ONEIOS_S25U_UI=1") != NULL);
	CHECK(imgp.ip_envc == 4);
}

static void
case_s25u_only_targets_and_existing_env(void)
{
	struct image_params imgp;
	const char *const initial[] = { "ONEIOS_S25U_UI=0", NULL };
	init_imgp(&imgp, initial);
	g_has_s25u_marker = 1;
	g_has_s25u_dylib = 1;
	g_leaf = "WidgetRenderer_Default";

	unsigned mask = oneios_extra_inject_mask(&imgp);
	CHECK(mask == ONEIOS_EXTRA_INJECT_S25U_UI);
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, NULL, mask) == 0);
	CHECK(strcmp(find_env(&imgp, "DYLD_INSERT_LIBRARIES="),
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/liboneios-s25u-ui.dylib") == 0);
	CHECK(count_env(&imgp, "ONEIOS_S25U_UI=") == 1);
	CHECK(strcmp(find_env(&imgp, "ONEIOS_S25U_UI="), "ONEIOS_S25U_UI=0") == 0);

	g_leaf = "launchd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
}

static void
case_cell_sms_marker_and_targets(void)
{
	struct image_params imgp;
	init_imgp(&imgp, NULL);
	g_has_sms_marker = 1;
	g_has_sms_dylib = 1;

	g_leaf = "imagent";
	unsigned mask = oneios_extra_inject_mask(&imgp);
	CHECK(mask == ONEIOS_EXTRA_INJECT_CELL_SMS);
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, NULL, mask) == 0);
	CHECK(strcmp(find_env(&imgp, "DYLD_INSERT_LIBRARIES="),
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/liboneios-cellsms.dylib") == 0);
	CHECK(find_env(&imgp, "ONEIOS_S25U_UI=") == NULL);

	init_imgp(&imgp, NULL);
	g_leaf = "MobileSMS";
	mask = oneios_extra_inject_mask(&imgp);
	CHECK(mask == ONEIOS_EXTRA_INJECT_CELL_SMS);
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, NULL, mask) == 0);
	CHECK(strcmp(find_env(&imgp, "DYLD_INSERT_LIBRARIES="),
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/liboneios-cellsms.dylib") == 0);

	g_leaf = "SpringBoard";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "callservicesd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);

	oneios_cell_sms_arg = 0;
	g_leaf = "imagent";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
}

static void
case_cell_voice_dt_and_targets(void)
{
	struct image_params imgp;
	init_imgp(&imgp, NULL);
	g_dt_cell_voice = true;
	g_has_voice_dylib = 1;

	g_leaf = "callservicesd";
	unsigned mask = oneios_extra_inject_mask(&imgp);
	CHECK(mask == ONEIOS_EXTRA_INJECT_CELL_VOICE);
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, NULL, mask) == 0);
	CHECK(strcmp(find_env(&imgp, "DYLD_INSERT_LIBRARIES="),
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/liboneios-cellvoice.dylib") == 0);
	CHECK(find_env(&imgp, "ONEIOS_S25U_UI=") == NULL);

	init_imgp(&imgp, NULL);
	g_leaf = "MobilePhone";
	mask = oneios_extra_inject_mask(&imgp);
	CHECK(mask == ONEIOS_EXTRA_INJECT_CELL_VOICE);
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, NULL, mask) == 0);
	CHECK(strcmp(find_env(&imgp, "DYLD_INSERT_LIBRARIES="),
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/liboneios-cellvoice.dylib") == 0);

	g_leaf = "imagent";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "backboardd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);

	oneios_cell_voice_arg = 0;
	g_leaf = "callservicesd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
}

static void
case_bootarg_enable_and_cell_killswitch(void)
{
	struct image_params imgp;
	init_imgp(&imgp, NULL);
	oneios_cell_sms_arg = 1;
	oneios_cell_voice_arg = 1;
	oneios_s25u_ui_arg = 1;
	g_has_cell_dylib = 1;
	g_has_s25u_dylib = 1;
	g_has_sms_dylib = 1;
	g_has_voice_dylib = 1;

	g_leaf = "MobileSMS";
	CHECK(oneios_extra_inject_mask(&imgp) == (ONEIOS_EXTRA_INJECT_S25U_UI | ONEIOS_EXTRA_INJECT_CELL_SMS));
	g_leaf = "MobilePhone";
	CHECK(oneios_extra_inject_mask(&imgp) == (ONEIOS_EXTRA_INJECT_S25U_UI | ONEIOS_EXTRA_INJECT_CELL_VOICE));
	g_leaf = "Camera";
	CHECK(oneios_extra_inject_mask(&imgp) == ONEIOS_EXTRA_INJECT_S25U_UI);

	/* oneios-cell=0 turns off cellui/cellsms/cellvoice while leaving s25u-ui unaffected */
	oneios_cell_arg = 0;
	oneios_cell_ui_arg = 1;
	g_leaf = "imagent";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "callservicesd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "FTMInternal";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "MobileSMS";
	CHECK(oneios_extra_inject_mask(&imgp) == ONEIOS_EXTRA_INJECT_S25U_UI);
	g_leaf = "MobilePhone";
	CHECK(oneios_extra_inject_mask(&imgp) == ONEIOS_EXTRA_INJECT_S25U_UI);
	g_leaf = "SpringBoard";
	CHECK(oneios_extra_inject_mask(&imgp) == ONEIOS_EXTRA_INJECT_S25U_UI);
}

static void
case_gnss_dt_marker_and_cell_independence(void)
{
	struct image_params imgp;
	init_imgp(&imgp, NULL);
	g_dt_gnss = true;
	oneios_cell_arg = 0; /* oneios-cell=0 must not turn off GNSS */
	g_has_gnss_dylib = 1;

	g_leaf = "locationd";
	unsigned mask = oneios_extra_inject_mask(&imgp);
	CHECK(mask == ONEIOS_EXTRA_INJECT_GNSS);
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, NULL, mask) == 0);
	CHECK(strcmp(find_env(&imgp, "DYLD_INSERT_LIBRARIES="),
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/liboneios-gnss.dylib") == 0);
	CHECK(find_env(&imgp, "ONEIOS_S25U_UI=") == NULL);

	g_leaf = "SpringBoard";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "gpsd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);

	oneios_gnss_arg = 0;
	g_leaf = "locationd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);

	/* Marker / boot-arg alone (fork-isolated): verify boot-arg enables too. */
	g_dt_gnss = false;
	oneios_gnss_arg = 1;
	g_has_gnss_marker = 1;
	CHECK(oneios_extra_inject_mask(&imgp) == ONEIOS_EXTRA_INJECT_GNSS);
}

static void
case_expanded_cellui_and_s25u_ui_targets(void)
{
	struct image_params imgp;
	init_imgp(&imgp, NULL);
	g_dt_cell_ui = true;
	g_dt_s25u_ui = true;
	g_dt_cell_sms = true;
	g_dt_cell_voice = true;
	g_has_cell_dylib = 1;
	g_has_s25u_dylib = 1;
	g_has_sms_dylib = 1;
	g_has_voice_dylib = 1;

	/* FTMInternal gets liboneios-cellui.dylib (gated on cell=1), not s25u-ui. */
	g_leaf = "FTMInternal";
	unsigned mask = oneios_extra_inject_mask(&imgp);
	CHECK(mask == ONEIOS_EXTRA_INJECT_CELL_UI);
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, NULL, mask) == 0);
	CHECK(strcmp(find_env(&imgp, "DYLD_INSERT_LIBRARIES="),
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/liboneios-cellui.dylib") == 0);

	/* Maps gets liboneios-s25u-ui.dylib + ONEIOS_S25U_UI=1. */
	init_imgp(&imgp, NULL);
	g_leaf = "Maps";
	mask = oneios_extra_inject_mask(&imgp);
	CHECK(mask == ONEIOS_EXTRA_INJECT_S25U_UI);
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, NULL, mask) == 0);
	CHECK(strcmp(find_env(&imgp, "DYLD_INSERT_LIBRARIES="),
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/liboneios-s25u-ui.dylib") == 0);
	CHECK(find_env(&imgp, "ONEIOS_S25U_UI=1") != NULL);

	/* InputUI gets liboneios-s25u-ui.dylib + ONEIOS_S25U_UI=1. */
	init_imgp(&imgp, NULL);
	g_leaf = "InputUI";
	mask = oneios_extra_inject_mask(&imgp);
	CHECK(mask == ONEIOS_EXTRA_INJECT_S25U_UI);
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, NULL, mask) == 0);
	CHECK(strcmp(find_env(&imgp, "DYLD_INSERT_LIBRARIES="),
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/liboneios-s25u-ui.dylib") == 0);
	CHECK(find_env(&imgp, "ONEIOS_S25U_UI=1") != NULL);

	/* MobileSMS gets both s25u-ui and cellsms colon-concatenated. */
	init_imgp(&imgp, NULL);
	g_leaf = "MobileSMS";
	mask = oneios_extra_inject_mask(&imgp);
	CHECK(mask == (ONEIOS_EXTRA_INJECT_S25U_UI | ONEIOS_EXTRA_INJECT_CELL_SMS));
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, NULL, mask) == 0);
	CHECK(strcmp(find_env(&imgp, "DYLD_INSERT_LIBRARIES="),
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/liboneios-s25u-ui.dylib:/System/Library/Extensions/liboneios-cellsms.dylib") == 0);

	/* MobilePhone gets both s25u-ui and cellvoice colon-concatenated. */
	init_imgp(&imgp, NULL);
	g_leaf = "MobilePhone";
	mask = oneios_extra_inject_mask(&imgp);
	CHECK(mask == (ONEIOS_EXTRA_INJECT_S25U_UI | ONEIOS_EXTRA_INJECT_CELL_VOICE));
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, NULL, mask) == 0);
	CHECK(strcmp(find_env(&imgp, "DYLD_INSERT_LIBRARIES="),
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/liboneios-s25u-ui.dylib:/System/Library/Extensions/liboneios-cellvoice.dylib") == 0);

	/* oneios-cell=0 disables FTMInternal cellui while leaving Maps and InputUI s25u-ui active. */
	oneios_cell_arg = 0;
	g_leaf = "FTMInternal";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "Maps";
	CHECK(oneios_extra_inject_mask(&imgp) == ONEIOS_EXTRA_INJECT_S25U_UI);
	g_leaf = "InputUI";
	CHECK(oneios_extra_inject_mask(&imgp) == ONEIOS_EXTRA_INJECT_S25U_UI);
}

static void
case_fairplay_stub_lane_and_dedup(void)
{
	struct image_params imgp;
	init_imgp(&imgp, NULL);
	oneios_cell_arg = 0;
	g_dt_fairplay_stub = true;
	g_has_fairplay_dylib = 1;

	g_leaf = "fairplayd.H2";
	unsigned mask = oneios_extra_inject_mask(&imgp);
	CHECK(mask == ONEIOS_EXTRA_INJECT_FAIRPLAY);
	/* Even if 0124 sapd_env also selects liboneios-fairplay.dylib, list append deduplicates. */
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8,
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/liboneios-fairplay.dylib", mask) == 0);
	CHECK(strcmp(find_env(&imgp, "DYLD_INSERT_LIBRARIES="),
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/liboneios-fairplay.dylib") == 0);

	g_leaf = "SpringBoard";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);

	oneios_fairplay_stub_arg = 0;
	g_leaf = "fairplayd.H2";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
}

static void
case_bio_lane_multi_targets_and_pearl_job(void)
{
	struct image_params imgp;
	init_imgp(&imgp, NULL);
	oneios_cell_arg = 0; /* oneios-cell=0 must not turn off bio */
	oneios_bio_arg = 2;  /* fp-only (> 0) also activates injection and pearl job */
	g_dt_s25u_ui = true;
	g_has_bio_dylib = 1;
	g_has_s25u_dylib = 1;

	g_leaf = "biometrickitd";
	unsigned mask = oneios_extra_inject_mask(&imgp);
	CHECK(mask == ONEIOS_EXTRA_INJECT_BIO);
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, NULL, mask) == 0);
	CHECK(strcmp(find_env(&imgp, "DYLD_INSERT_LIBRARIES="),
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/liboneios-bio.dylib") == 0);

	init_imgp(&imgp, NULL);
	g_leaf = "Preferences";
	mask = oneios_extra_inject_mask(&imgp);
	CHECK(mask == (ONEIOS_EXTRA_INJECT_S25U_UI | ONEIOS_EXTRA_INJECT_BIO));
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, NULL, mask) == 0);
	CHECK(strcmp(find_env(&imgp, "DYLD_INSERT_LIBRARIES="),
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/liboneios-s25u-ui.dylib:/System/Library/Extensions/liboneios-bio.dylib") == 0);

	init_imgp(&imgp, NULL);
	g_leaf = "SpringBoard";
	mask = oneios_extra_inject_mask(&imgp);
	CHECK(mask == (ONEIOS_EXTRA_INJECT_S25U_UI | ONEIOS_EXTRA_INJECT_BIO));

	g_leaf = "coreauthd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);

	/* Auto-enable com.apple.biometrickitd.pearl check */
	CHECK(strcmp(oneios_extra_enable_jobs(NULL), "com.apple.biometrickitd.pearl") == 0);
	CHECK(strcmp(oneios_extra_enable_jobs("com.apple.foo"), "com.apple.foo,com.apple.biometrickitd.pearl") == 0);

	oneios_bio_arg = 0;
	g_dt_bio = true;
	g_leaf = "biometrickitd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	CHECK(oneios_extra_enable_jobs(NULL) == NULL);
	CHECK(strcmp(oneios_extra_enable_jobs("com.apple.foo"), "com.apple.foo") == 0);

	oneios_bio_arg = -1;
	g_dt_bio = true;
	CHECK(strcmp(oneios_extra_enable_jobs(NULL), "com.apple.biometrickitd.pearl") == 0);
}

static void
case_anisette_lane_and_dt_env(void)
{
	struct image_params imgp;
	init_imgp(&imgp, NULL);
	oneios_cell_arg = 0; /* oneios-cell=0 must not turn off anisette */
	g_dt_anisette = true;
	g_has_anisette_dylib = 1;
	g_dt_anisette_url = "https://anisette.example.com:6969/v3";
	g_dt_anisette_client_info = "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1>";

	/* Non-akd processes stay untouched */
	g_leaf = "SpringBoard";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "accountsd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);

	/* akd gets liboneios-anisette.dylib + ONEIOS_ANISETTE_URL + ONEIOS_ANISETTE_CLIENT_INFO */
	g_leaf = "akd";
	unsigned mask = oneios_extra_inject_mask(&imgp);
	CHECK(mask == ONEIOS_EXTRA_INJECT_ANISETTE);
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, NULL, mask) == 0);
	CHECK(strcmp(find_env(&imgp, "DYLD_INSERT_LIBRARIES="),
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/liboneios-anisette.dylib") == 0);
	CHECK(strcmp(find_env(&imgp, "ONEIOS_ANISETTE_URL="),
	    "ONEIOS_ANISETTE_URL=https://anisette.example.com:6969/v3") == 0);
	CHECK(strcmp(find_env(&imgp, "ONEIOS_ANISETTE_CLIENT_INFO="),
	    "ONEIOS_ANISETTE_CLIENT_INFO=<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1>") == 0);

	/* Multi-dylib 0124 sapd_env colon-joins cleanly with ONEIOS_EXTRA_INJECT_ANISETTE without duplicates. */
	init_imgp(&imgp, NULL);
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8,
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/libhakios-mescal.dylib:/System/Library/Extensions/liboneios-appleid.dylib",
	    ONEIOS_EXTRA_INJECT_ANISETTE) == 0);
	CHECK(strcmp(find_env(&imgp, "DYLD_INSERT_LIBRARIES="),
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/libhakios-mescal.dylib:"
	    "/System/Library/Extensions/liboneios-appleid.dylib:"
	    "/System/Library/Extensions/liboneios-anisette.dylib") == 0);

	/* URL scheme/ASCII validation rejects invalid URLs and skips env injection cleanly */
	const char *const bad_urls[] = {
		"ftp://127.0.0.1:6969",
		"http://",
		"https://",
		"http://127.0.0.1:6969/bad space",
		"not-a-url",
	};
	for (size_t i = 0; i < sizeof(bad_urls) / sizeof(bad_urls[0]); ++i) {
		init_imgp(&imgp, NULL);
		g_dt_anisette_url = bad_urls[i];
		g_dt_anisette_client_info = NULL;
		CHECK(oneios_dyld_inject_env_apply(&imgp, 8, NULL, ONEIOS_EXTRA_INJECT_ANISETTE) == 0);
		CHECK(find_env(&imgp, "ONEIOS_ANISETTE_URL=") == NULL);
		CHECK(find_env(&imgp, "ONEIOS_ANISETTE_CLIENT_INFO=") == NULL);
	}

	/* Caller-supplied keys are preserved without duplication */
	const char *const existing[] = {
		"ONEIOS_ANISETTE_URL=http://127.0.0.1:1234",
		"ONEIOS_ANISETTE_CLIENT_INFO=custom",
		NULL,
	};
	init_imgp(&imgp, existing);
	g_dt_anisette_url = "https://other.example/v3";
	g_dt_anisette_client_info = "other";
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, NULL, ONEIOS_EXTRA_INJECT_ANISETTE) == 0);
	CHECK(count_env(&imgp, "ONEIOS_ANISETTE_URL=") == 1);
	CHECK(strcmp(find_env(&imgp, "ONEIOS_ANISETTE_URL="), "ONEIOS_ANISETTE_URL=http://127.0.0.1:1234") == 0);
	CHECK(count_env(&imgp, "ONEIOS_ANISETTE_CLIENT_INFO=") == 1);
	CHECK(strcmp(find_env(&imgp, "ONEIOS_ANISETTE_CLIENT_INFO="), "ONEIOS_ANISETTE_CLIENT_INFO=custom") == 0);

	/* Kill switch oneios-anisette=0 disables lane even when DT flag is set */
	oneios_anisette_arg = 0;
	g_leaf = "akd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
}

int
main(void)
{
	int bad = 0;
	bad += run_child(case_s24u_default_inert_even_with_dylibs);
	bad += run_child(case_kill_switches_before_leaf_read);
	bad += run_child(case_missing_dylib_never_aborts_exec);
	bad += run_child(case_dt_multi_colon_concat_and_prior_env);
	bad += run_child(case_s25u_only_targets_and_existing_env);
	bad += run_child(case_cell_sms_marker_and_targets);
	bad += run_child(case_cell_voice_dt_and_targets);
	bad += run_child(case_bootarg_enable_and_cell_killswitch);
	bad += run_child(case_gnss_dt_marker_and_cell_independence);
	bad += run_child(case_expanded_cellui_and_s25u_ui_targets);
	bad += run_child(case_fairplay_stub_lane_and_dedup);
	bad += run_child(case_bio_lane_multi_targets_and_pearl_job);
	bad += run_child(case_anisette_lane_and_dt_env);
	if (bad == 0) {
		printf("0128: multi-dylib inject gates + colon concat + missing-dylib guard: 13 cases\n");
	}
	return bad != 0;
}
