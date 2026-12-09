/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Host unit tests for drivers/net/oneios_pdp.c:
 * - IFNET_FAMILY_CELLULAR plumber registration (PF_INET & PF_INET6)
 * - proto_plumb -> ifnet_attach_protocol -> pre_output -> framer -> pdp_output TX (single + chain)
 * - pdp_rx_packet -> ifnet_input -> pdp_demux -> pdp_proto_input -> proto_input RX (IPv4 & IPv6)
 * - pdp_ioctl flags / MTU / multicast / address ioctls
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sys/param.h>
#include <sys/errno.h>
#include <sys/kpi_mbuf.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <net/if.h>
#include <net/if_types.h>
#include <net/init.h>
#include <net/kpi_interface.h>
#include <net/kpi_protocol.h>
#include <net/bpf.h>
#include <pexpert/pexpert.h>

#include "../net/oneios_pdp.h"
#include "../net/oneios_eth_virtio.h"
#include "../cell/oneios_cell_proto.h"

struct test_mbuf {
	uint8_t buf[OEV_BUF_BYTES];
	size_t len;
	void *hdr;
	ifnet_t rcvif;
	struct test_mbuf *nextpkt;
};

struct test_ifnet {
	struct ifnet_init_eparams params;
	u_int16_t flags;
	u_int32_t eflags;
	u_int32_t mtu;
	u_int8_t hdrlen;
	u_int8_t addrlen;
	u_int64_t baudrate;
	int refcnt;
	bool attached;
	u_int64_t packets_in;
	u_int64_t bytes_in;
	u_int64_t errors_in;
	u_int64_t packets_out;
	u_int64_t bytes_out;
	u_int64_t errors_out;
	struct ifnet_attach_proto_param inet_proto;
	bool inet_attached;
	struct ifnet_attach_proto_param inet6_proto;
	bool inet6_attached;
};

struct plumber_entry {
	protocol_family_t proto;
	ifnet_family_t family;
	proto_plumb_handler plumb;
	proto_unplumb_handler unplumb;
};

typedef void (*oneios_pdp_config_fn)(const struct ob_cell_pdp_config *cfg);

static struct {
	net_init_func_ptr net_init_cb;
	struct plumber_entry plumbers[8];
	size_t plumber_count;
	struct test_ifnet *ifp;
	bool raw_ip;
	oev_attach_fn eth_attach;
	oev_input_fn eth_input;
	oev_link_fn eth_link;
	oneios_pdp_config_fn pdp_cfg_cb;
	struct ob_cell_pdp_config pdp_cfg;
	bool has_pdp_cfg;
	uint8_t tx_pkts[8][OEV_RAW_IP_MAX];
	unsigned tx_lens[8];
	size_t tx_count;
	uint8_t proto_in_pkts[8][OEV_RAW_IP_MAX];
	size_t proto_in_lens[8];
	protocol_family_t proto_in_fams[8];
	size_t proto_in_count;
	errno_t force_proto_in_err;
} g_mock;

/* ---- Mock kernel/driver KPIs ---- */

bool
PE_parse_boot_argn(const char *arg_string, void *arg_ptr, int max_len)
{
	if (strcmp(arg_string, "oneios-pdp") == 0 && max_len >= (int)sizeof(uint32_t)) {
		*(uint32_t *)arg_ptr = 1u;
		return true;
	}
	return false;
}

errno_t
net_init_add(net_init_func_ptr init_func)
{
	g_mock.net_init_cb = init_func;
	return 0;
}

void
oneios_pdp_register_config_cb(oneios_pdp_config_fn cb)
{
	g_mock.pdp_cfg_cb = cb;
}

bool
oneios_cell_copy_pdp_config(struct ob_cell_pdp_config *out)
{
	if (!g_mock.has_pdp_cfg || !out) {
		return false;
	}
	*out = g_mock.pdp_cfg;
	return true;
}

void
oneios_eth_virtio_set_raw_ip(bool raw_ip)
{
	g_mock.raw_ip = raw_ip;
}

void
oneios_eth_virtio_start(oev_attach_fn attach_cb, oev_input_fn input_cb, oev_link_fn link_cb)
{
	g_mock.eth_attach = attach_cb;
	g_mock.eth_input = input_cb;
	g_mock.eth_link = link_cb;
}

int
oneios_eth_virtio_tx(const void *frame, unsigned length)
{
	if (!frame || length > OEV_RAW_IP_MAX || g_mock.tx_count >= 8u) {
		return -1;
	}
	memcpy(g_mock.tx_pkts[g_mock.tx_count], frame, length);
	g_mock.tx_lens[g_mock.tx_count] = length;
	g_mock.tx_count++;
	return 0;
}

errno_t
proto_register_plumber(protocol_family_t proto_fam, ifnet_family_t if_fam,
    proto_plumb_handler plumb, proto_unplumb_handler unplumb)
{
	if (!plumb || g_mock.plumber_count >= 8u) {
		return EINVAL;
	}
	for (size_t i = 0; i < g_mock.plumber_count; i++) {
		if (g_mock.plumbers[i].proto == proto_fam && g_mock.plumbers[i].family == if_fam) {
			return EEXIST;
		}
	}
	g_mock.plumbers[g_mock.plumber_count++] = (struct plumber_entry){
	    .proto = proto_fam, .family = if_fam, .plumb = plumb, .unplumb = unplumb};
	return 0;
}

void
proto_unregister_plumber(protocol_family_t proto_fam, ifnet_family_t if_fam)
{
	(void)proto_fam;
	(void)if_fam;
}

static errno_t
mock_proto_plumb(protocol_family_t proto_fam, ifnet_t ifp)
{
	for (size_t i = 0; i < g_mock.plumber_count; i++) {
		if (g_mock.plumbers[i].proto == proto_fam && g_mock.plumbers[i].family == ifp->params.family) {
			return g_mock.plumbers[i].plumb(ifp, proto_fam);
		}
	}
	return ENXIO;
}

errno_t
ifnet_attach_protocol(ifnet_t ifp, protocol_family_t protocol_family, const struct ifnet_attach_proto_param *proto_details)
{
	if (!ifp || !proto_details || !proto_details->input || !proto_details->pre_output) {
		return EINVAL;
	}
	if (protocol_family == PF_INET) {
		if (ifp->inet_attached) {
			return EEXIST;
		}
		ifp->inet_proto = *proto_details;
		ifp->inet_attached = true;
		return 0;
	}
	if (protocol_family == PF_INET6) {
		if (ifp->inet6_attached) {
			return EEXIST;
		}
		ifp->inet6_proto = *proto_details;
		ifp->inet6_attached = true;
		return 0;
	}
	return EPROTONOSUPPORT;
}

errno_t
proto_input(protocol_family_t protocol, mbuf_t packet)
{
	assert(packet != NULL);
	/* Mirrors XNU ip_input.c:1000 VERIFY(inifp != NULL). */
	assert(mbuf_pkthdr_rcvif(packet) == g_mock.ifp);
	if (g_mock.force_proto_in_err != 0) {
		return g_mock.force_proto_in_err;
	}
	if (!packet || g_mock.proto_in_count >= 8u) {
		return ENOMEM;
	}
	g_mock.proto_in_fams[g_mock.proto_in_count] = protocol;
	g_mock.proto_in_lens[g_mock.proto_in_count] = packet->len;
	memcpy(g_mock.proto_in_pkts[g_mock.proto_in_count], packet->buf, packet->len);
	g_mock.proto_in_count++;
	mbuf_freem(packet);
	return 0;
}

errno_t
ifnet_allocate_extended(const struct ifnet_init_eparams *init, ifnet_t *interface)
{
	if (!init || !interface || init->ver != IFNET_INIT_CURRENT_VERSION) {
		return EINVAL;
	}
	struct test_ifnet *ifp = (struct test_ifnet *)calloc(1, sizeof(*ifp));
	if (!ifp) {
		return ENOMEM;
	}
	ifp->params = *init;
	ifp->refcnt = 1;
	g_mock.ifp = ifp;
	*interface = ifp;
	return 0;
}

errno_t
ifnet_attach(ifnet_t ifp, const struct sockaddr_dl *ll_addr)
{
	(void)ll_addr;
	ifp->attached = true;
	return 0;
}

errno_t
ifnet_reference(ifnet_t ifp)
{
	ifp->refcnt++;
	return 0;
}

errno_t
ifnet_release(ifnet_t ifp)
{
	if (ifp && --ifp->refcnt <= 0) {
		free(ifp);
	}
	return 0;
}

errno_t
ifnet_set_flags(ifnet_t ifp, u_int16_t new_flags, u_int16_t mask)
{
	ifp->flags = (u_int16_t)((ifp->flags & ~mask) | (new_flags & mask));
	return 0;
}

u_int16_t
ifnet_flags(ifnet_t ifp)
{
	return ifp->flags;
}

errno_t
ifnet_set_eflags(ifnet_t ifp, u_int32_t new_flags, u_int32_t mask)
{
	ifp->eflags = (ifp->eflags & ~mask) | (new_flags & mask);
	return 0;
}

errno_t
ifnet_set_mtu(ifnet_t ifp, u_int32_t mtu)
{
	ifp->mtu = mtu;
	return 0;
}

errno_t
ifnet_set_hdrlen(ifnet_t ifp, u_int8_t hdrlen)
{
	ifp->hdrlen = hdrlen;
	return 0;
}

errno_t
ifnet_set_addrlen(ifnet_t ifp, u_int8_t addrlen)
{
	ifp->addrlen = addrlen;
	return 0;
}

errno_t
ifnet_set_baudrate(ifnet_t ifp, u_int64_t baudrate)
{
	ifp->baudrate = baudrate;
	return 0;
}

errno_t
ifnet_stat_increment_out(ifnet_t ifp, u_int32_t packets_out, u_int32_t bytes_out, u_int32_t errors_out)
{
	ifp->packets_out += packets_out;
	ifp->bytes_out += bytes_out;
	ifp->errors_out += errors_out;
	return 0;
}

errno_t
ifnet_stat_increment_in(ifnet_t ifp, u_int32_t packets_in, u_int32_t bytes_in, u_int32_t errors_in)
{
	ifp->packets_in += packets_in;
	ifp->bytes_in += bytes_in;
	ifp->errors_in += errors_in;
	return 0;
}

errno_t
ifnet_input(ifnet_t ifp, mbuf_t first_packet, const struct ifnet_stat_increment_param *stats)
{
	protocol_family_t pf = 0;
	errno_t err;

	assert(ifp != NULL && first_packet != NULL);
	assert(mbuf_pkthdr_rcvif(first_packet) == ifp);
	if (stats) {
		ifp->packets_in += stats->packets_in;
		ifp->bytes_in += stats->bytes_in;
		ifp->errors_in += stats->errors_in;
	}
	err = ifp->params.demux(ifp, first_packet, NULL, &pf);
	if (err != 0) {
		mbuf_freem(first_packet);
		return err;
	}
	if (pf == PF_INET && ifp->inet_attached) {
		return ifp->inet_proto.input(ifp, pf, first_packet, NULL);
	}
	if (pf == PF_INET6 && ifp->inet6_attached) {
		return ifp->inet6_proto.input(ifp, pf, first_packet, NULL);
	}
	mbuf_freem(first_packet);
	return ENOENT;
}

errno_t
bpf_attach(ifnet_t ifp, u_int32_t dlt, u_int32_t hdrlen, void *send, void *tap)
{
	(void)ifp; (void)dlt; (void)hdrlen; (void)send; (void)tap;
	return 0;
}

void
bpf_tap_out(ifnet_t ifp, u_int32_t dlt, mbuf_t m, void *hdr, size_t hlen)
{
	(void)ifp; (void)dlt; (void)m; (void)hdr; (void)hlen;
}

void
bpf_tap_in(ifnet_t ifp, u_int32_t dlt, mbuf_t m, void *hdr, size_t hlen)
{
	(void)ifp; (void)dlt; (void)m; (void)hdr; (void)hlen;
}

size_t
mbuf_pkthdr_len(mbuf_t m)
{
	return m ? m->len : 0u;
}

void
mbuf_pkthdr_setlen(mbuf_t m, size_t len)
{
	if (m) {
		m->len = len;
	}
}

void
mbuf_pkthdr_setheader(mbuf_t m, void *hdr)
{
	if (m) {
		m->hdr = hdr;
	}
}

ifnet_t
mbuf_pkthdr_rcvif(const mbuf_t mbuf)
{
	return mbuf ? mbuf->rcvif : NULL;
}

errno_t
mbuf_pkthdr_setrcvif(mbuf_t mbuf, ifnet_t ifp)
{
	if (!mbuf) {
		return EINVAL;
	}
	mbuf->rcvif = ifp;
	return 0;
}

size_t
mbuf_len(mbuf_t m)
{
	return m ? m->len : 0u;
}

void *
mbuf_data(mbuf_t m)
{
	return m ? m->buf : NULL;
}

errno_t
mbuf_copydata(mbuf_t m, size_t off, size_t len, void *out)
{
	if (!m || !out || off + len > m->len) {
		return EINVAL;
	}
	memcpy(out, m->buf + off, len);
	return 0;
}

errno_t
mbuf_copyback(mbuf_t m, size_t off, size_t len, const void *data, int how)
{
	(void)how;
	if (!m || !data || off + len > sizeof(m->buf)) {
		return EINVAL;
	}
	memcpy(m->buf + off, data, len);
	if (off + len > m->len) {
		m->len = off + len;
	}
	return 0;
}

errno_t
mbuf_allocpacket(int how, size_t len, unsigned int *maxchunks, mbuf_t *m)
{
	(void)how;
	if (!m || len > OEV_BUF_BYTES) {
		return EINVAL;
	}
	struct test_mbuf *pkt = (struct test_mbuf *)calloc(1, sizeof(*pkt));
	if (!pkt) {
		return ENOMEM;
	}
	pkt->len = len;
	if (maxchunks) {
		*maxchunks = 1u;
	}
	*m = pkt;
	return 0;
}

void
mbuf_freem(mbuf_t m)
{
	free(m);
}

mbuf_t
mbuf_nextpkt(const mbuf_t m)
{
	return m ? m->nextpkt : NULL;
}

void
mbuf_setnextpkt(mbuf_t m, mbuf_t next)
{
	if (m) {
		m->nextpkt = next;
	}
}

static mbuf_t
make_mbuf(const uint8_t *data, size_t len)
{
	mbuf_t m = NULL;
	unsigned int chunks = 1u;
	assert(mbuf_allocpacket(MBUF_DONTWAIT, len, &chunks, &m) == 0 && m != NULL);
	assert(mbuf_copyback(m, 0, len, data, MBUF_DONTWAIT) == 0);
	return m;
}

int
main(void)
{
	uint8_t mac[6] = {0x02, 0xd7, 0xf5, 0x7c, 0xb2, 0xe8};

	g_mock.has_pdp_cfg = true;
	g_mock.pdp_cfg.version = OB_CELL_PDP_CFG_VERSION;
	g_mock.pdp_cfg.flags = OB_CELL_PDP_FLAG_LINK_UP | OB_CELL_PDP_FLAG_IPV4;
	g_mock.pdp_cfg.mtu = 1430u;

	oneios_pdp_start();
	assert(g_mock.net_init_cb != NULL);
	g_mock.net_init_cb();
	assert(g_mock.raw_ip);
	assert(g_mock.eth_attach != NULL && g_mock.eth_input != NULL && g_mock.eth_link != NULL);
	assert(g_mock.eth_attach(mac, false) == 0);
	assert(oneios_pdp_active());
	assert(g_mock.ifp != NULL && g_mock.ifp->attached);
	assert(g_mock.ifp->params.family == IFNET_FAMILY_CELLULAR);
	assert(g_mock.ifp->params.type == IFT_CELLULAR);
	assert(g_mock.ifp->params.framer_extended != NULL);
	assert(g_mock.ifp->mtu == 1430u);
	assert((g_mock.ifp->flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING));

	/* 1. XNU in_domifattach / in6_domifattach plumbing must succeed (no ENXIO = 6). */
	assert(mock_proto_plumb(PF_INET, g_mock.ifp) == 0);
	assert(mock_proto_plumb(PF_INET6, g_mock.ifp) == 0);
	assert(g_mock.ifp->inet_attached);
	assert(g_mock.ifp->inet6_attached);

	/* 2. Outbound pre_output + framer_extended + pdp_output TX path (including packet chain). */
	uint8_t ip4_a[28] = {0x45, 0, 0, 28, 0, 1, 0, 0, 64, 17, 0, 0, 192, 168, 77, 2, 1, 1, 1, 1};
	uint8_t ip4_b[28] = {0x45, 0, 0, 28, 0, 2, 0, 0, 64, 6, 0, 0, 192, 168, 77, 2, 8, 8, 8, 8};
	mbuf_t m_a = make_mbuf(ip4_a, sizeof(ip4_a));
	mbuf_t m_b = make_mbuf(ip4_b, sizeof(ip4_b));
	char frame_type[16] = {0};
	char ll_dst[16] = {0};
	assert(g_mock.ifp->inet_proto.pre_output(g_mock.ifp, PF_INET, &m_a, NULL, NULL, frame_type, ll_dst) == 0);
	protocol_family_t ft = 0;
	memcpy(&ft, frame_type, sizeof(ft));
	assert(ft == PF_INET);
	u_int32_t pre_len = 99u, post_len = 99u;
	assert(g_mock.ifp->params.framer_extended(g_mock.ifp, &m_a, NULL, ll_dst, frame_type, &pre_len, &post_len) == 0);
	assert(pre_len == 0u && post_len == 0u);
	mbuf_setnextpkt(m_a, m_b);
	assert(g_mock.ifp->params.output(g_mock.ifp, m_a) == 0);
	assert(g_mock.tx_count == 2u);
	assert(g_mock.tx_lens[0] == sizeof(ip4_a) && memcmp(g_mock.tx_pkts[0], ip4_a, sizeof(ip4_a)) == 0);
	assert(g_mock.tx_lens[1] == sizeof(ip4_b) && memcmp(g_mock.tx_pkts[1], ip4_b, sizeof(ip4_b)) == 0);
	assert(g_mock.ifp->packets_out == 2u);

	/* 3. Inbound RX path: raw IPv4 and IPv6 demuxed and delivered to proto_input. */
	uint8_t ip6_rx[48] = {0x60};
	ip6_rx[6] = 17;
	g_mock.eth_input(ip4_a, sizeof(ip4_a));
	g_mock.eth_input(ip6_rx, sizeof(ip6_rx));
	assert(g_mock.proto_in_count == 2u);
	assert(g_mock.proto_in_fams[0] == PF_INET && g_mock.proto_in_lens[0] == sizeof(ip4_a));
	assert(g_mock.proto_in_fams[1] == PF_INET6 && g_mock.proto_in_lens[1] == sizeof(ip6_rx));

	/* proto_input failure increments errors_in and does not leak. */
	g_mock.force_proto_in_err = EINVAL;
	g_mock.eth_input(ip4_a, sizeof(ip4_a));
	assert(g_mock.ifp->errors_in == 1u);
	g_mock.force_proto_in_err = 0;

	/* Direct pdp_proto_input fallback sets rcvif when initially NULL before proto_input. */
	mbuf_t m_null_rcvif = make_mbuf(ip4_a, sizeof(ip4_a));
	assert(mbuf_pkthdr_rcvif(m_null_rcvif) == NULL);
	assert(g_mock.ifp->inet_proto.input(g_mock.ifp, PF_INET, m_null_rcvif, NULL) == 0);
	assert(g_mock.proto_in_count == 3u);
	assert(g_mock.proto_in_fams[2] == PF_INET && g_mock.proto_in_lens[2] == sizeof(ip4_a));

	/* 4. ioctls: multicast + address + flags + MTU. */
	assert(g_mock.ifp->params.ioctl(g_mock.ifp, SIOCADDMULTI, NULL) == 0);
	assert(g_mock.ifp->params.ioctl(g_mock.ifp, SIOCDELMULTI, NULL) == 0);
	assert(g_mock.ifp->params.ioctl(g_mock.ifp, SIOCAIFADDR, NULL) == 0);
	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	ifr.ifr_mtu = 1420;
	assert(g_mock.ifp->params.ioctl(g_mock.ifp, SIOCSIFMTU, &ifr) == 0);
	assert(g_mock.ifp->mtu == 1420u);

	g_mock.ifp->params.detach(g_mock.ifp);
	assert(!oneios_pdp_active());

	printf("drivers/net: pdp_ip0 plumber, framer, TX/RX, and ioctl ok\n");
	return 0;
}
