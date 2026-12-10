/*
 * SPDX-License-Identifier: MIT
 *
 * Host unit tests for userland/anisette/oneios_anisette_proto.h (C11, ASan + UBSan).
 */
#include "oneios_anisette_proto.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void
test_url_parser_and_format(void)
{
	struct oneios_anisette_url u;
	char buf[ONEIOS_ANISETTE_URL_MAX];

	assert(oneios_anisette_parse_url("http://192.168.77.1:6969", &u));
	assert(!u.is_tls);
	assert(!u.is_ipv6);
	assert(strcmp(u.host, "192.168.77.1") == 0);
	assert(u.port == 6969u);
	assert(strcmp(u.base_path, "") == 0);

	assert(oneios_anisette_format_ws_url(&u, buf, sizeof(buf)));
	assert(strcmp(buf, "ws://192.168.77.1:6969/v3/provisioning_session") == 0);
	assert(oneios_anisette_format_headers_url(&u, buf, sizeof(buf)));
	assert(strcmp(buf, "http://192.168.77.1:6969/v3/get_headers") == 0);
	assert(oneios_anisette_format_client_info_path(&u, buf, sizeof(buf)));
	assert(strcmp(buf, "/v3/client_info") == 0);
	assert(oneios_anisette_format_client_info_url(&u, buf, sizeof(buf)));
	assert(strcmp(buf, "http://192.168.77.1:6969/v3/client_info") == 0);
	assert(oneios_anisette_format_v1_url(&u, buf, sizeof(buf)));
	assert(strcmp(buf, "http://192.168.77.1:6969/") == 0);
	assert(oneios_anisette_format_host_header(&u, buf, sizeof(buf)));
	assert(strcmp(buf, "192.168.77.1:6969") == 0);

	assert(oneios_anisette_parse_url("http://192.168.77.1/", &u));
	assert(!u.is_tls);
	assert(u.port == 80u);
	assert(strcmp(u.base_path, "") == 0);
	assert(oneios_anisette_format_host_header(&u, buf, sizeof(buf)));
	assert(strcmp(buf, "192.168.77.1") == 0);

	assert(oneios_anisette_parse_url("https://ani.example.com/v3root/", &u));
	assert(u.is_tls);
	assert(u.port == 443u);
	assert(strcmp(u.host, "ani.example.com") == 0);
	assert(strcmp(u.base_path, "/v3root") == 0);
	assert(oneios_anisette_format_ws_url(&u, buf, sizeof(buf)));
	assert(strcmp(buf, "wss://ani.example.com:443/v3root/v3/provisioning_session") == 0);
	assert(oneios_anisette_format_headers_url(&u, buf, sizeof(buf)));
	assert(strcmp(buf, "https://ani.example.com:443/v3root/v3/get_headers") == 0);
	assert(oneios_anisette_format_client_info_path(&u, buf, sizeof(buf)));
	assert(strcmp(buf, "/v3root/v3/client_info") == 0);
	assert(oneios_anisette_format_client_info_url(&u, buf, sizeof(buf)));
	assert(strcmp(buf, "https://ani.example.com:443/v3root/v3/client_info") == 0);
	assert(oneios_anisette_format_v1_url(&u, buf, sizeof(buf)));
	assert(strcmp(buf, "https://ani.example.com:443/v3root") == 0);
	assert(oneios_anisette_format_v1_path(&u, buf, sizeof(buf)));
	assert(strcmp(buf, "/v3root") == 0);
	assert(oneios_anisette_format_host_header(&u, buf, sizeof(buf)));
	assert(strcmp(buf, "ani.example.com") == 0);

	assert(oneios_anisette_parse_url("http://[fe80::1]:8080/sub///", &u));
	assert(!u.is_tls);
	assert(u.is_ipv6);
	assert(strcmp(u.host, "fe80::1") == 0);
	assert(u.port == 8080u);
	assert(strcmp(u.base_path, "/sub") == 0);
	assert(oneios_anisette_format_ws_url(&u, buf, sizeof(buf)));
	assert(strcmp(buf, "ws://[fe80::1]:8080/sub/v3/provisioning_session") == 0);
	assert(oneios_anisette_format_client_info_url(&u, buf, sizeof(buf)));
	assert(strcmp(buf, "http://[fe80::1]:8080/sub/v3/client_info") == 0);

	/* Reject malformed/unsafe URLs. */
	assert(!oneios_anisette_parse_url(NULL, &u));
	assert(!oneios_anisette_parse_url("", &u));
	assert(!oneios_anisette_parse_url("ftp://example.com", &u));
	assert(!oneios_anisette_parse_url("ws://example.com", &u));
	assert(!oneios_anisette_parse_url("http://", &u));
	assert(!oneios_anisette_parse_url("https:///path", &u));
	assert(!oneios_anisette_parse_url("http://host:0", &u));
	assert(!oneios_anisette_parse_url("http://host:65536", &u));
	assert(!oneios_anisette_parse_url("http://host:99999999999", &u));
	assert(!oneios_anisette_parse_url("http://host:abc", &u));
	assert(!oneios_anisette_parse_url("http://host:", &u));
	assert(!oneios_anisette_parse_url("http://host\n", &u));
	assert(!oneios_anisette_parse_url("http://host with space", &u));
	assert(!oneios_anisette_parse_url("http://user@host", &u));
	assert(!oneios_anisette_parse_url("http://host?a=1", &u));
	assert(!oneios_anisette_parse_url("http://host#frag", &u));
	assert(!oneios_anisette_parse_url("http://[::1", &u));
	assert(!oneios_anisette_parse_url("http://[]", &u));
}

static void
test_conf_line_parser(void)
{
	char k[64], v[256];

	assert(oneios_anisette_parse_conf_line("url=http://192.168.77.1:6969\n", k, sizeof(k), v, sizeof(v)));
	assert(strcmp(k, "url") == 0);
	assert(strcmp(v, "http://192.168.77.1:6969") == 0);

	assert(oneios_anisette_parse_conf_line("  client-info = auto  \r\n", k, sizeof(k), v, sizeof(v)));
	assert(strcmp(k, "client-info") == 0);
	assert(strcmp(v, "auto") == 0);

	assert(!oneios_anisette_parse_conf_line("# comment\n", k, sizeof(k), v, sizeof(v)));
	assert(!oneios_anisette_parse_conf_line("   \n", k, sizeof(k), v, sizeof(v)));
	assert(!oneios_anisette_parse_conf_line("no_equals", k, sizeof(k), v, sizeof(v)));
	assert(!oneios_anisette_parse_conf_line("=missing_key", k, sizeof(k), v, sizeof(v)));
}

static void
test_base64_and_crypto(void)
{
	char enc[128];
	uint8_t dec[128];
	size_t len = 0;

	/* RFC 4648 test vectors. */
	static const char *const plain[7] = {"", "f", "fo", "foo", "foob", "fooba", "foobar"};
	static const char *const b64[7] = {"", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy"};
	for (size_t i = 0; i < 7u; i++) {
		size_t plen = strlen(plain[i]);
		assert(oneios_base64_encode((const uint8_t *)plain[i], plen, enc, sizeof(enc), &len));
		assert(strcmp(enc, b64[i]) == 0);
		assert(oneios_base64_decode(enc, len, dec, sizeof(dec), &len));
		assert(len == plen);
		if (plen > 0) {
			assert(memcmp(dec, plain[i], plen) == 0);
		}
	}

	/* Strict validation failures. */
	assert(!oneios_base64_decode("abc", 3u, dec, sizeof(dec), &len));
	assert(!oneios_base64_decode("Zm=v", 4u, dec, sizeof(dec), &len));
	assert(!oneios_base64_decode("Zm9*", 4u, dec, sizeof(dec), &len));
	assert(!oneios_base64_decode("Zh==", 4u, dec, sizeof(dec), &len)); /* non-zero pad bit */
	assert(!oneios_base64_decode("Zm9v", 4u, dec, 2u, &len));        /* out_cap too small */

	/* SHA-256("abc"). */
	uint8_t digest[32];
	oneios_sha256((const uint8_t *)"abc", 3u, digest);
	static const uint8_t abc_sha256[32] = {
	    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
	    0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
	    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
	    0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
	};
	assert(memcmp(digest, abc_sha256, 32u) == 0);

	/* mdLu & non-mutating uppercase UUID + in-place UUIDv4 normalization. */
	uint8_t zero16[16];
	memset(zero16, 0, sizeof(zero16));
	char md_lu[65];
	oneios_anisette_compute_md_lu(zero16, md_lu);
	assert(strcmp(md_lu, "374708FFF7719DD5979EC875D56CD2286F6D3CF7EC317A3B25632AAB28EC37BB") == 0);

	char uuid[37];
	oneios_anisette_format_uuid(zero16, uuid);
	assert(strcmp(uuid, "00000000-0000-0000-0000-000000000000") == 0);

	uint8_t sample16[16] = {
	    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0xab, 0xcd,
	    0xef, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde,
	};
	oneios_anisette_format_uuid(sample16, uuid);
	assert(strcmp(uuid, "00112233-4455-ABCD-EF12-3456789ABCDE") == 0);
	assert(sample16[6] == 0xabu && sample16[8] == 0xefu);

	oneios_anisette_normalize_uuidv4(zero16);
	assert(zero16[6] == 0x40u && zero16[8] == 0x80u);
	oneios_anisette_format_uuid(zero16, uuid);
	assert(strcmp(uuid, "00000000-0000-4000-8000-000000000000") == 0);

	uint8_t norm_digest[32];
	char norm_hex[65];
	static const char hex_upper[17] = "0123456789ABCDEF";
	oneios_sha256(zero16, 16u, norm_digest);
	for (size_t i = 0; i < 32u; i++) {
		norm_hex[i * 2u] = hex_upper[(norm_digest[i] >> 4u) & 0x0fu];
		norm_hex[i * 2u + 1u] = hex_upper[norm_digest[i] & 0x0fu];
	}
	norm_hex[64] = '\0';
	oneios_anisette_compute_md_lu(zero16, md_lu);
	assert(strcmp(md_lu, norm_hex) == 0);

	/* Idempotent on already-normalized UUIDv4 bytes. */
	uint8_t norm_copy[16];
	memcpy(norm_copy, zero16, sizeof(norm_copy));
	oneios_anisette_normalize_uuidv4(norm_copy);
	assert(memcmp(norm_copy, zero16, sizeof(norm_copy)) == 0);

	/* RFC 6455 Sec-WebSocket-Accept test vector. */
	char accept[29];
	assert(oneios_ws_compute_accept_key("dGhlIHNhbXBsZSBub25jZQ==", accept));
	assert(strcmp(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == 0);
}

static void
test_json_and_anisette_messages(void)
{
	uint8_t id[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
	uint8_t pb[4] = {0xde, 0xad, 0xbe, 0xef};
	char buf[512];
	char val[128];

	assert(oneios_anisette_build_ws_identifier_json(id, buf, sizeof(buf)));
	assert(strcmp(buf, "{\"identifier\":\"AAECAwQFBgcICQoLDA0ODw==\"}") == 0);

	assert(oneios_anisette_build_ws_spim_json("QUJD", buf, sizeof(buf)));
	assert(strcmp(buf, "{\"spim\":\"QUJD\"}") == 0);

	assert(oneios_anisette_build_ws_end_json("UFQN", "VEs=", buf, sizeof(buf)));
	assert(strcmp(buf, "{\"ptm\":\"UFQN\",\"tk\":\"VEs=\"}") == 0);

	assert(oneios_anisette_build_get_headers_json(id, pb, sizeof(pb), buf, sizeof(buf)));
	assert(strcmp(buf, "{\"identifier\":\"AAECAwQFBgcICQoLDA0ODw==\",\"adi_pb\":\"3q2+7w==\"}") == 0);

	const char *ws_end = " { \"nested\" : {\"cpim\":\"WRONG\"}, \"result\" : \"GiveEndProvisioningData\" , \"cpim\" : \"Q1BJ\\\\TQ==\" } ";
	assert(oneios_anisette_parse_ws_result(ws_end, strlen(ws_end), val, sizeof(val)));
	assert(strcmp(val, "GiveEndProvisioningData") == 0);
	assert(oneios_anisette_parse_ws_cpim(ws_end, strlen(ws_end), val, sizeof(val)));
	assert(strcmp(val, "Q1BJ\\TQ==") == 0);

	const char *ws_ok = "{\"result\":\"ProvisioningSuccess\",\"adi_pb\":\"3q2+7w==\"}";
	assert(oneios_anisette_parse_ws_adi_pb(ws_ok, strlen(ws_ok), val, sizeof(val)));
	assert(strcmp(val, "3q2+7w==") == 0);

	/* v3 / v1 headers JSON (string and numeric rinfo). */
	const char *hdr_json =
	    "{\"X-Apple-I-MD-M\":\"Zm9v\",\"X-Apple-I-MD\":\"YmFy\",\"X-Apple-I-MD-RINFO\":17106176,"
	    "\"X-Apple-I-MD-LU\":\"ABCD\",\"X-Mme-Device-Id\":\"11111111-2222-4333-8444-555555555555\"}";
	struct oneios_anisette_headers hdrs;
	assert(oneios_anisette_parse_headers_json(hdr_json, strlen(hdr_json), &hdrs));
	assert(strcmp(hdrs.md_m, "Zm9v") == 0);
	assert(strcmp(hdrs.md, "YmFy") == 0);
	assert(hdrs.has_rinfo && hdrs.rinfo == 17106176ULL);
	assert(hdrs.has_md_lu && strcmp(hdrs.md_lu, "ABCD") == 0);
	assert(hdrs.has_device_id &&
	       strcmp(hdrs.device_id, "11111111-2222-4333-8444-555555555555") == 0);

	/* Reprovision triggers. */
	const char *err1 = "{\"result\":\"ProvisioningRequired\",\"code\":-45061}";
	const char *err2 = "{\"error\":\"InvalidIdentifier (-45052)\"}";
	assert(oneios_anisette_needs_reprovision(err1, strlen(err1)));
	assert(oneios_anisette_needs_reprovision(err2, strlen(err2)));
	assert(!oneios_anisette_needs_reprovision(hdr_json, strlen(hdr_json)));

	/* /v3/client_info JSON parser + header-safety rejections. */
	char ci_out[ONEIOS_ANISETTE_CLIENT_INFO_MAX];
	char ua_out[ONEIOS_ANISETTE_USER_AGENT_MAX];
	const char *ci_ok =
	    "{\"client_info\":\"<MacBookPro13,2> <macOS;13.1;22C65> "
	    "<com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>\","
	    "\"user_agent\":\"akd/1.0 CFNetwork/808.1.4\"}";
	assert(oneios_anisette_parse_client_info_json(
	    ci_ok, strlen(ci_ok), ci_out, sizeof(ci_out), ua_out, sizeof(ua_out)));
	assert(strcmp(ci_out,
	              "<MacBookPro13,2> <macOS;13.1;22C65> "
	              "<com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>") == 0);
	assert(strcmp(ua_out, "akd/1.0 CFNetwork/808.1.4") == 0);

	const char *ci_missing_ua = "{\"client_info\":\"<MacBookPro13,2>\"}";
	assert(!oneios_anisette_parse_client_info_json(
	    ci_missing_ua, strlen(ci_missing_ua), ci_out, sizeof(ci_out), ua_out, sizeof(ua_out)));
	assert(ci_out[0] == '\0' && ua_out[0] == '\0');

	const char *ci_empty = "{\"client_info\":\"\",\"user_agent\":\"akd/1.0 CFNetwork/808.1.4\"}";
	assert(!oneios_anisette_parse_client_info_json(
	    ci_empty, strlen(ci_empty), ci_out, sizeof(ci_out), ua_out, sizeof(ua_out)));
	assert(ci_out[0] == '\0' && ua_out[0] == '\0');

	const char *ci_crlf = "{\"client_info\":\"<MacBookPro13,2>\",\"user_agent\":\"akd/1.0\\r\\nX-Evil: 1\"}";
	assert(!oneios_anisette_parse_client_info_json(
	    ci_crlf, strlen(ci_crlf), ci_out, sizeof(ci_out), ua_out, sizeof(ua_out)));
	assert(ci_out[0] == '\0' && ua_out[0] == '\0');

	const char *ci_nonascii = "{\"client_info\":\"<Mac\\u00e9>\",\"user_agent\":\"akd/1.0 CFNetwork/808.1.4\"}";
	assert(!oneios_anisette_parse_client_info_json(
	    ci_nonascii, strlen(ci_nonascii), ci_out, sizeof(ci_out), ua_out, sizeof(ua_out)));
	assert(ci_out[0] == '\0' && ua_out[0] == '\0');

	char tiny_ci[8];
	char tiny_ua[8];
	assert(!oneios_anisette_parse_client_info_json(
	    ci_ok, strlen(ci_ok), tiny_ci, sizeof(tiny_ci), ua_out, sizeof(ua_out)));
	assert(!oneios_anisette_parse_client_info_json(
	    ci_ok, strlen(ci_ok), ci_out, sizeof(ci_out), tiny_ua, sizeof(tiny_ua)));
}

static void
test_ws_frames(void)
{
	const uint8_t mask[4] = {0x12, 0x34, 0x56, 0x78};
	size_t sizes[3] = {19u, 300u, 70000u};

	for (size_t s = 0; s < 3u; s++) {
		size_t plen = sizes[s];
		uint8_t *plain = (uint8_t *)malloc(plen);
		uint8_t *wire = (uint8_t *)malloc(plen + 32u);
		uint8_t *dec = (uint8_t *)malloc(plen + 32u);
		assert(plain && wire && dec);

		for (size_t i = 0; i < plen; i++) {
			plain[i] = (uint8_t)('A' + (i % 26u));
		}

		size_t wire_len = 0;
		assert(oneios_ws_encode_frame(ONEIOS_WS_OP_TEXT, plain, plen, mask, wire, plen + 32u, &wire_len));
		assert((wire[0] & 0x8fu) == 0x81u);
		assert((wire[1] & 0x80u) == 0x80u);

		struct oneios_ws_frame f;
		size_t consumed = 0;
		assert(oneios_ws_decode_frame(wire, 1u, &f, dec, plen + 32u, &consumed) == ONEIOS_WS_NEED_MORE);
		assert(oneios_ws_decode_frame(wire, wire_len - 1u, &f, dec, plen + 32u, &consumed) == ONEIOS_WS_NEED_MORE);
		assert(oneios_ws_decode_frame(wire, wire_len, &f, dec, plen + 32u, &consumed) == ONEIOS_WS_OK);
		assert(consumed == wire_len);
		assert(f.fin);
		assert(f.opcode == ONEIOS_WS_OP_TEXT);
		assert(f.masked);
		assert(f.payload_len == plen);
		assert(memcmp(dec, plain, plen) == 0);

		free(plain);
		free(wire);
		free(dec);
	}

	/* Unmasked server frame + RSV rejection. */
	const uint8_t srv[7] = {0x81, 0x05, 'h', 'e', 'l', 'l', 'o'};
	struct oneios_ws_frame f;
	uint8_t out[16];
	size_t consumed = 0;
	assert(oneios_ws_decode_frame(srv, sizeof(srv), &f, out, sizeof(out), &consumed) == ONEIOS_WS_OK);
	assert(!f.masked && f.payload_len == 5u && memcmp(out, "hello", 5u) == 0);

	const uint8_t bad_rsv[2] = {0x91, 0x00};
	assert(oneios_ws_decode_frame(bad_rsv, sizeof(bad_rsv), &f, out, sizeof(out), &consumed) == ONEIOS_WS_ERR);
}

static void
test_http_head_and_chunked(void)
{
	const char *resp =
	    "HTTP/1.1 101 Switching Protocols\r\n"
	    "Upgrade: websocket\r\n"
	    "Connection: Upgrade\r\n"
	    "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
	    "\r\nEXTRA";
	size_t hdr_end = 0;
	assert(oneios_http_find_header_end((const uint8_t *)resp, strlen(resp), &hdr_end));
	assert(memcmp(resp + hdr_end, "EXTRA", 5u) == 0);

	struct oneios_http_head head;
	assert(oneios_http_parse_response_head(resp, hdr_end, &head));
	assert(head.status_code == 101);
	assert(strcmp(head.ws_accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == 0);

	const char *chunked_hdr =
	    "HTTP/1.1 200 OK\r\n"
	    "Transfer-Encoding: chunked\r\n"
	    "\r\n";
	assert(oneios_http_parse_response_head(chunked_hdr, strlen(chunked_hdr), &head));
	assert(head.status_code == 200);
	assert(head.is_chunked);

	const char *chunk_body = "5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
	uint8_t out[64];
	size_t out_len = 0;
	assert(oneios_http_decode_chunked((const uint8_t *)chunk_body, 10u, out, sizeof(out), &out_len) ==
	       ONEIOS_HTTP_NEED_MORE);
	assert(oneios_http_decode_chunked((const uint8_t *)chunk_body, strlen(chunk_body), out, sizeof(out), &out_len) ==
	       ONEIOS_HTTP_OK);
	assert(out_len == 11u);
	assert(memcmp(out, "hello world", 11u) == 0);

	const char *bad_chunk = "Z\r\nbad\r\n0\r\n\r\n";
	assert(oneios_http_decode_chunked((const uint8_t *)bad_chunk, strlen(bad_chunk), out, sizeof(out), &out_len) ==
	       ONEIOS_HTTP_ERR);
}

static void
test_gsa_helpers(void)
{
	assert(strcmp(ONEIOS_ANISETTE_AUTO_CLIENT_INFO,
	              "<MacBookPro13,2> <macOS;13.1;22C65> "
	              "<com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>") == 0);
	assert(strcmp(ONEIOS_ANISETTE_AUTO_USER_AGENT, "akd/1.0 CFNetwork/808.1.4") == 0);

	assert(strcmp(oneios_anisette_effective_client_info(NULL), ONEIOS_ANISETTE_AUTO_CLIENT_INFO) == 0);
	assert(strcmp(oneios_anisette_effective_client_info(""), ONEIOS_ANISETTE_AUTO_CLIENT_INFO) == 0);
	assert(strcmp(oneios_anisette_effective_client_info("<Mac15,3>"), "<Mac15,3>") == 0);

	assert(strcmp(oneios_anisette_effective_user_agent(NULL), ONEIOS_ANISETTE_AUTO_USER_AGENT) == 0);
	assert(strcmp(oneios_anisette_effective_user_agent(""), ONEIOS_ANISETTE_AUTO_USER_AGENT) == 0);
	assert(strcmp(oneios_anisette_effective_user_agent("CustomUA/1.0"), "CustomUA/1.0") == 0);

	assert(oneios_anisette_is_https_url("https://gsa.apple.com/grandslam/MidService/startMachineProvisioning"));
	assert(!oneios_anisette_is_https_url(NULL));
	assert(!oneios_anisette_is_https_url(""));
	assert(!oneios_anisette_is_https_url("https://"));
	assert(!oneios_anisette_is_https_url("http://gsa.apple.com/x"));

	char ts[32];
	assert(oneios_anisette_format_utc_iso8601(0, ts, sizeof(ts)));
	assert(strcmp(ts, "1970-01-01T00:00:00Z") == 0);
	assert(oneios_anisette_format_utc_iso8601(1700000000LL, ts, sizeof(ts)));
	assert(strcmp(ts, "2023-11-14T22:13:20Z") == 0);
	assert(oneios_anisette_format_utc_iso8601(1709164800LL, ts, sizeof(ts)));
	assert(strcmp(ts, "2024-02-29T00:00:00Z") == 0);
	assert(oneios_anisette_format_utc_iso8601(1765286264LL, ts, sizeof(ts)));
	assert(strcmp(ts, "2025-12-09T13:17:44Z") == 0);
	assert(oneios_anisette_format_utc_iso8601(253402300799LL, ts, sizeof(ts)));
	assert(strcmp(ts, "9999-12-31T23:59:59Z") == 0);

	char small[20];
	assert(!oneios_anisette_format_utc_iso8601(0, small, sizeof(small)));
	assert(small[0] == '\0');
	assert(!oneios_anisette_format_utc_iso8601(-1, ts, sizeof(ts)));
	assert(!oneios_anisette_format_utc_iso8601(253402300800LL, ts, sizeof(ts)));
	assert(!oneios_anisette_format_utc_iso8601(0, NULL, sizeof(ts)));
}

static void
test_server_pool_and_cache_helpers(void)
{
	struct oneios_anisette_url u, u2;
	char hkey[ONEIOS_ANISETTE_HOST_MAX + 16u];

	/* Normalized host:port keys (lowercased). */
	assert(oneios_anisette_parse_url("https://ANI.JKCOXSON.COM/sub", &u));
	assert(oneios_anisette_format_host_key(&u, hkey, sizeof(hkey)));
	assert(strcmp(hkey, "ani.jkcoxson.com:443") == 0);

	assert(oneios_anisette_parse_url("http://[FE80::1]:8080/", &u));
	assert(oneios_anisette_format_host_key(&u, hkey, sizeof(hkey)));
	assert(strcmp(hkey, "[fe80::1]:8080") == 0);

	char tiny[6];
	assert(!oneios_anisette_format_host_key(&u, tiny, sizeof(tiny)));
	assert(!oneios_anisette_format_host_key(NULL, hkey, sizeof(hkey)));

	/* URL equality (case-insensitive host). */
	assert(oneios_anisette_parse_url("https://ani.jkcoxson.com", &u));
	assert(oneios_anisette_parse_url("https://ANI.JKCOXSON.COM:443/", &u2));
	assert(oneios_anisette_urls_equal(&u, &u2));
	assert(oneios_anisette_parse_url("https://ani.jkcoxson.com:8443", &u2));
	assert(!oneios_anisette_urls_equal(&u, &u2));

	/* Empty or all-invalid URL list must return 0 (opt-in inertness). */
	struct oneios_anisette_url pool[ONEIOS_ANISETTE_MAX_SERVERS];
	assert(oneios_anisette_build_server_list(NULL, true, pool, ONEIOS_ANISETTE_MAX_SERVERS) == 0u);
	assert(oneios_anisette_build_server_list("", true, pool, ONEIOS_ANISETTE_MAX_SERVERS) == 0u);
	assert(oneios_anisette_build_server_list(" , ftp://bad , ws://bad ", true, pool, ONEIOS_ANISETTE_MAX_SERVERS) == 0u);

	/* Single custom URL + 5 fallbacks. */
	size_t n = oneios_anisette_build_server_list("http://192.168.77.1:6969", true, pool, ONEIOS_ANISETTE_MAX_SERVERS);
	assert(n == 6u);
	assert(!pool[0].is_tls && strcmp(pool[0].host, "192.168.77.1") == 0 && pool[0].port == 6969u);
	assert(pool[1].is_tls && strcmp(pool[1].host, "mac-ani.jkcoxson.com") == 0);
	assert(pool[2].is_tls && strcmp(pool[2].host, "ani.jkcoxson.com") == 0);
	assert(pool[3].is_tls && strcmp(pool[3].host, "ani.sidestore.zip") == 0);
	assert(pool[4].is_tls && strcmp(pool[4].host, "ani.sidestore.io") == 0);
	assert(pool[5].is_tls && strcmp(pool[5].host, "ani.sidestore.app") == 0);

	/* Comma-separated primary list with deduplication against fallbacks (case-insensitive). */
	n = oneios_anisette_build_server_list(
	    " https://ANI.SIDESTORE.APP/ , bad://ignored , https://custom.example.com:8443/v3 , https://ani.sidestore.app ",
	    true, pool, ONEIOS_ANISETTE_MAX_SERVERS);
	assert(n == 6u);
	assert(strcmp(pool[0].host, "ANI.SIDESTORE.APP") == 0);
	assert(strcmp(pool[1].host, "custom.example.com") == 0 && pool[1].port == 8443u);
	assert(strcmp(pool[2].host, "mac-ani.jkcoxson.com") == 0);
	assert(strcmp(pool[3].host, "ani.jkcoxson.com") == 0);
	assert(strcmp(pool[4].host, "ani.sidestore.zip") == 0);
	assert(strcmp(pool[5].host, "ani.sidestore.io") == 0);

	/* Without fallbacks and bounded output capacity. */
	n = oneios_anisette_build_server_list("https://a.example.com, https://b.example.com", false, pool, 1u);
	assert(n == 1u);
	assert(strcmp(pool[0].host, "a.example.com") == 0);

	/* OTP cache TTL (15s) and host cooldown (60s) helpers. */
	uint64_t t0 = 1000000000ULL;
	assert(oneios_anisette_cache_is_fresh(t0, t0, ONEIOS_ANISETTE_OTP_CACHE_TTL_NS));
	assert(oneios_anisette_cache_is_fresh(t0, t0 + 5000000ULL, ONEIOS_ANISETTE_OTP_CACHE_TTL_NS));
	assert(oneios_anisette_cache_is_fresh(t0, t0 + ONEIOS_ANISETTE_OTP_CACHE_TTL_NS, ONEIOS_ANISETTE_OTP_CACHE_TTL_NS));
	assert(!oneios_anisette_cache_is_fresh(t0, t0 + ONEIOS_ANISETTE_OTP_CACHE_TTL_NS + 1ULL, ONEIOS_ANISETTE_OTP_CACHE_TTL_NS));
	assert(!oneios_anisette_cache_is_fresh(t0, t0 - 1ULL, ONEIOS_ANISETTE_OTP_CACHE_TTL_NS));

	assert(!oneios_anisette_cooldown_active(0u, t0));
	assert(oneios_anisette_cooldown_active(t0 + ONEIOS_ANISETTE_HOST_COOLDOWN_NS, t0 + 1ULL));
	assert(!oneios_anisette_cooldown_active(t0 + ONEIOS_ANISETTE_HOST_COOLDOWN_NS, t0 + ONEIOS_ANISETTE_HOST_COOLDOWN_NS));
	assert(!oneios_anisette_cooldown_active(t0 + ONEIOS_ANISETTE_HOST_COOLDOWN_NS, 0u));
}

int
main(void)
{
	test_url_parser_and_format();
	test_conf_line_parser();
	test_base64_and_crypto();
	test_json_and_anisette_messages();
	test_ws_frames();
	test_http_head_and_chunked();
	test_gsa_helpers();
	test_server_pool_and_cache_helpers();
	printf("test_anisette: all assertions passed\n");
	return 0;
}
