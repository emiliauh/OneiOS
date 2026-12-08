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
static int g_has_cell_marker = 0;
static int g_has_s25u_marker = 0;
static int g_has_sms_marker = 0;
static int g_has_voice_marker = 0;
static int g_has_gnss_marker = 0;
static int g_has_cell_dylib = 0;
static int g_has_s25u_dylib = 0;
static int g_has_sms_dylib = 0;
static int g_has_voice_dylib = 0;
static int g_has_gnss_dylib = 0;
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
	return false;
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
	const char *const targets[] = { "SpringBoard", "Preferences", "imagent", "MobileSMS", "callservicesd", "MobilePhone", "locationd" };
	for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); ++i) {
		g_leaf = targets[i];
		CHECK(oneios_extra_inject_mask(&imgp) == 0);
	}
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
	g_dt_cell_ui = true;
	g_dt_s25u_ui = true;
	g_dt_cell_sms = true;
	g_dt_cell_voice = true;
	g_dt_gnss = true;
	g_has_cell_dylib = 1;
	g_has_s25u_dylib = 1;
	g_has_sms_dylib = 1;
	g_has_voice_dylib = 1;
	g_has_gnss_dylib = 1;
	g_leaf = "SpringBoard";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "imagent";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "callservicesd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "locationd";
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
	g_has_cell_dylib = 0;
	g_has_s25u_dylib = 0;
	g_has_sms_dylib = 0;
	g_has_voice_dylib = 0;
	g_has_gnss_dylib = 0;
	g_leaf = "SpringBoard";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "imagent";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "callservicesd";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "locationd";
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
	CHECK(mask == (ONEIOS_INJECT_CELL_UI | ONEIOS_INJECT_S25U_UI));
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, 1, mask) == 0);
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
	CHECK(mask == ONEIOS_INJECT_S25U_UI);
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, 0, mask) == 0);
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
	CHECK(mask == ONEIOS_INJECT_CELL_SMS);
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, 0, mask) == 0);
	CHECK(strcmp(find_env(&imgp, "DYLD_INSERT_LIBRARIES="),
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/liboneios-cellsms.dylib") == 0);
	CHECK(find_env(&imgp, "ONEIOS_S25U_UI=") == NULL);

	init_imgp(&imgp, NULL);
	g_leaf = "MobileSMS";
	mask = oneios_extra_inject_mask(&imgp);
	CHECK(mask == ONEIOS_INJECT_CELL_SMS);
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, 0, mask) == 0);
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
	CHECK(mask == ONEIOS_INJECT_CELL_VOICE);
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, 0, mask) == 0);
	CHECK(strcmp(find_env(&imgp, "DYLD_INSERT_LIBRARIES="),
	    "DYLD_INSERT_LIBRARIES=/System/Library/Extensions/liboneios-cellvoice.dylib") == 0);
	CHECK(find_env(&imgp, "ONEIOS_S25U_UI=") == NULL);

	init_imgp(&imgp, NULL);
	g_leaf = "MobilePhone";
	mask = oneios_extra_inject_mask(&imgp);
	CHECK(mask == ONEIOS_INJECT_CELL_VOICE);
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, 0, mask) == 0);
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
	CHECK(oneios_extra_inject_mask(&imgp) == ONEIOS_INJECT_CELL_SMS);
	g_leaf = "MobilePhone";
	CHECK(oneios_extra_inject_mask(&imgp) == ONEIOS_INJECT_CELL_VOICE);
	g_leaf = "Camera";
	CHECK(oneios_extra_inject_mask(&imgp) == ONEIOS_INJECT_S25U_UI);

	/* oneios-cell=0 turns off cellui/cellsms/cellvoice while leaving s25u-ui unaffected */
	oneios_cell_arg = 0;
	oneios_cell_ui_arg = 1;
	g_leaf = "MobileSMS";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "MobilePhone";
	CHECK(oneios_extra_inject_mask(&imgp) == 0);
	g_leaf = "SpringBoard";
	CHECK(oneios_extra_inject_mask(&imgp) == ONEIOS_INJECT_S25U_UI);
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
	CHECK(mask == ONEIOS_INJECT_GNSS);
	CHECK(oneios_dyld_inject_env_apply(&imgp, 8, 0, mask) == 0);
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
	CHECK(oneios_extra_inject_mask(&imgp) == ONEIOS_INJECT_GNSS);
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
	if (bad == 0) {
		printf("0128: multi-dylib inject gates + colon concat + missing-dylib guard: 9 cases\n");
	}
	return bad != 0;
}
