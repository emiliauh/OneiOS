#include <stdio.h>
#include <string.h>

#include "../oneios_anisette_header_policy.h"

static int failures = 0;

#define CHECK(cond) \
	do { \
		if (!(cond)) { \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			failures++; \
		} \
	} while (0)

static void
test_host_classifier(void)
{
	/* Allowed Apple auth hosts (case-insensitive) */
	CHECK(oneios_anisette_host_is_apple_auth("gsa.apple.com"));
	CHECK(oneios_anisette_host_is_apple_auth("GSA.APPLE.COM"));
	CHECK(oneios_anisette_host_is_apple_auth("idmsa.apple.com"));
	CHECK(oneios_anisette_host_is_apple_auth("Idmsa.Apple.Com"));
	CHECK(oneios_anisette_host_is_apple_auth("setup.icloud.com"));
	CHECK(oneios_anisette_host_is_apple_auth("gsas.apple.com"));
	CHECK(oneios_anisette_host_is_apple_auth("GSAS.Apple.com"));
	CHECK(oneios_anisette_host_is_apple_auth("appleid.apple.com"));
	CHECK(oneios_anisette_host_is_apple_auth("APPLEID.APPLE.COM"));
	CHECK(oneios_anisette_host_is_apple_auth("auth.apple.com"));
	CHECK(oneios_anisette_host_is_apple_auth("gsa-ws.apple.com"));
	CHECK(oneios_anisette_host_is_apple_auth("buy.itunes.apple.com"));
	CHECK(oneios_anisette_host_is_apple_auth("P12-BUY.ITUNES.APPLE.COM"));
	CHECK(oneios_anisette_host_is_apple_auth("p45-ckdatabasews.icloud.com"));
	CHECK(oneios_anisette_host_is_apple_auth("auth.icloud.com"));

	/* Explicit rejections */
	CHECK(!oneios_anisette_host_is_apple_auth(NULL));
	CHECK(!oneios_anisette_host_is_apple_auth(""));
	CHECK(!oneios_anisette_host_is_apple_auth("192.168.77.1"));
	CHECK(!oneios_anisette_host_is_apple_auth("127.0.0.1"));
	CHECK(!oneios_anisette_host_is_apple_auth("example.com"));
	CHECK(!oneios_anisette_host_is_apple_auth("notapple.com"));
	CHECK(!oneios_anisette_host_is_apple_auth("apple.com.evil.com"));
	CHECK(!oneios_anisette_host_is_apple_auth("gsa.apple.com.evil.com"));
	CHECK(!oneios_anisette_host_is_apple_auth("appleid.apple.com.evil.com"));
	CHECK(!oneios_anisette_host_is_apple_auth("evil-appleid.apple.com"));
	CHECK(!oneios_anisette_host_is_apple_auth("evilauth.apple.com"));
	CHECK(!oneios_anisette_host_is_apple_auth("gsa-ws.apple.com.evil.com"));
	CHECK(!oneios_anisette_host_is_apple_auth("evil-itunes.apple.com"));
	CHECK(!oneios_anisette_host_is_apple_auth("evilicloud.com"));
	CHECK(!oneios_anisette_host_is_apple_auth(".icloud.com"));
	CHECK(!oneios_anisette_host_is_apple_auth("..icloud.com"));
	CHECK(!oneios_anisette_host_is_apple_auth(".itunes.apple.com"));
	CHECK(!oneios_anisette_host_is_apple_auth("itunes.apple.com"));
	CHECK(!oneios_anisette_host_is_apple_auth("icloud.com"));
}

static void
test_client_info_resolution(void)
{
	char ci[256];
	char ua[256];

	/* "auto" with NULL/empty User-Agent */
	memset(ci, 'X', sizeof(ci));
	memset(ua, 'Y', sizeof(ua));
	CHECK(oneios_anisette_resolve_client_info("auto", NULL, ci, sizeof(ci), ua, sizeof(ua)));
	CHECK(strcmp(ci, "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>") == 0);
	CHECK(strcmp(ua, "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)") == 0);

	memset(ci, 'X', sizeof(ci));
	memset(ua, 'Y', sizeof(ua));
	CHECK(oneios_anisette_resolve_client_info("auto", "", ci, sizeof(ci), ua, sizeof(ua)));
	CHECK(strcmp(ci, "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>") == 0);
	CHECK(strcmp(ua, "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)") == 0);

	/* "auto" with explicit User-Agent override */
	CHECK(oneios_anisette_resolve_client_info("auto", "CustomUA/2.0", ci, sizeof(ci), ua, sizeof(ua)));
	CHECK(strcmp(ci, "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>") == 0);
	CHECK(strcmp(ua, "CustomUA/2.0") == 0);

	/* NULL / empty preserves native <iPhone18,2> by leaving ci_out empty */
	memset(ci, 'X', sizeof(ci));
	memset(ua, 'Y', sizeof(ua));
	CHECK(oneios_anisette_resolve_client_info(NULL, NULL, ci, sizeof(ci), ua, sizeof(ua)));
	CHECK(ci[0] == '\0');
	CHECK(ua[0] == '\0');

	memset(ci, 'X', sizeof(ci));
	memset(ua, 'Y', sizeof(ua));
	CHECK(oneios_anisette_resolve_client_info("", "", ci, sizeof(ci), ua, sizeof(ua)));
	CHECK(ci[0] == '\0');
	CHECK(ua[0] == '\0');

	/* Explicit client-info override */
	CHECK(oneios_anisette_resolve_client_info("<Mac15,3> <Mac OS X;15.0;24A335> <com.apple.AuthKit/1>",
	                                          NULL, ci, sizeof(ci), ua, sizeof(ua)));
	CHECK(strcmp(ci, "<Mac15,3> <Mac OS X;15.0;24A335> <com.apple.AuthKit/1>") == 0);
	CHECK(ua[0] == '\0');
}

static void
test_buffer_boundaries_and_ascii_guards(void)
{
	char small_ci[8];
	char small_ua[8];
	char one[1];

	/* Small buffers must fail cleanly, stay NUL-terminated, and never overflow ASan bounds */
	memset(small_ci, 'A', sizeof(small_ci));
	memset(small_ua, 'B', sizeof(small_ua));
	CHECK(!oneios_anisette_resolve_client_info("auto", NULL, small_ci, sizeof(small_ci), small_ua, sizeof(small_ua)));
	CHECK(small_ci[0] == '\0');
	CHECK(small_ua[0] == '\0');

	/* Zero / 1-byte / NULL buffers */
	one[0] = 'Z';
	CHECK(oneios_anisette_resolve_client_info(NULL, NULL, one, sizeof(one), NULL, 0));
	CHECK(one[0] == '\0');
	CHECK(!oneios_anisette_resolve_client_info("auto", NULL, NULL, 0, NULL, 0));

	/* Exact boundary fit */
	char fit[6];
	char ua[4];
	CHECK(oneios_anisette_resolve_client_info("12345", "abc", fit, sizeof(fit), ua, sizeof(ua)));
	CHECK(strcmp(fit, "12345") == 0);
	CHECK(strcmp(ua, "abc") == 0);
	CHECK(!oneios_anisette_resolve_client_info("123456", "abcd", fit, sizeof(fit), ua, sizeof(ua)));
	CHECK(fit[0] == '\0');
	CHECK(ua[0] == '\0');

	/* Control chars / non-ASCII rejected (header injection guard) */
	char ci[64];
	CHECK(!oneios_anisette_resolve_client_info("bad\r\nX-Evil: 1", NULL, ci, sizeof(ci), ua, sizeof(ua)));
	CHECK(ci[0] == '\0');
	CHECK(!oneios_anisette_resolve_client_info("bad\x80val", NULL, ci, sizeof(ci), ua, sizeof(ua)));
	CHECK(ci[0] == '\0');
}

int
main(void)
{
	test_host_classifier();
	test_client_info_resolution();
	test_buffer_boundaries_and_ascii_guards();
	if (failures == 0) {
		printf("anisette headers policy: all tests passed\n");
	}
	return failures != 0;
}
