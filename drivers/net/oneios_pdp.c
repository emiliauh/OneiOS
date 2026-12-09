/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * OneiOS: Phase 1 true pdp_ip0 (IFT_CELLULAR, IFNET_FAMILY_CELLULAR) BSD cellular network driver.
 * Opt-in via boot-arg `oneios-pdp=1`; S24 Ultra default (`oneios-pdp=0`) leaves en1 Ethernet untouched.
 *
 * Uses XNU's `ifnet_allocate_extended` with `IFNET_INIT_LEGACY` (without `IFNET_INIT_NX_NOAUTO`) so XNU
 * automatically attaches Skywalk compat netif + `fsw_cellular` + transport netagent.
 */
#include <sys/param.h>
#include <sys/systm.h>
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
#include <kern/locks.h>
#include <pexpert/pexpert.h>

#include "oneios_pdp.h"
#include "oneios_eth_virtio.h"
#include "../cell/oneios_cell_proto.h"

typedef void (*oneios_pdp_config_fn)(const struct ob_cell_pdp_config *cfg);
extern void oneios_pdp_register_config_cb(oneios_pdp_config_fn cb);
extern bool oneios_cell_copy_pdp_config(struct ob_cell_pdp_config *out);

static LCK_GRP_DECLARE(pdp_grp, "oneios_pdp");
static LCK_MTX_DECLARE(pdp_lock, &pdp_grp);

static struct {
	bool ready;
	bool link_up;
	ifnet_t ifp;
} pdp;

static errno_t
pdp_output(ifnet_t ifp, mbuf_t m)
{
	uint8_t buf[OEV_RAW_IP_MAX];
	errno_t last_err = 0;

	while (m != NULL) {
		mbuf_t next = mbuf_nextpkt(m);
		size_t len;

		mbuf_setnextpkt(m, NULL);
		if (!pdp.ready || ifp != pdp.ifp) {
			if (ifp != NULL) {
				ifnet_stat_increment_out(ifp, 0, 0, 1);
			}
			mbuf_freem(m);
			last_err = ENETDOWN;
			m = next;
			continue;
		}
		len = mbuf_pkthdr_len(m);
		if (len < OEV_RAW_IP_MIN || len > sizeof(buf)) {
			ifnet_stat_increment_out(ifp, 0, 0, 1);
			mbuf_freem(m);
			last_err = EINVAL;
			m = next;
			continue;
		}
		bpf_tap_out(ifp, DLT_RAW, m, NULL, 0);
		if (mbuf_copydata(m, 0, len, buf) != 0 ||
		    oneios_eth_virtio_tx(buf, (unsigned)len) != 0) {
			ifnet_stat_increment_out(ifp, 0, 0, 1);
			mbuf_freem(m);
			last_err = EIO;
			m = next;
			continue;
		}
		ifnet_stat_increment_out(ifp, 1, (uint32_t)len, 0);
		mbuf_freem(m);
		m = next;
	}
	return last_err;
}

static errno_t
pdp_framer(ifnet_t ifp __unused, mbuf_t *m __unused, const struct sockaddr *dest __unused,
#ifdef IFNET_LLADDR_T
    IFNET_LLADDR_T dest_linkaddr __unused, IFNET_FRAME_TYPE_T frame_type __unused,
#else
    const char *dest_linkaddr __unused, const char *frame_type __unused,
#endif
    u_int32_t *prepend_len, u_int32_t *postpend_len)
{
	if (prepend_len != NULL) {
		*prepend_len = 0;
	}
	if (postpend_len != NULL) {
		*postpend_len = 0;
	}
	return 0;
}

static errno_t
pdp_proto_input(ifnet_t ifp, protocol_family_t protocol, mbuf_t m, char *frame_header __unused)
{
	if (m == NULL) {
		return EINVAL;
	}
	if (ifp != NULL && mbuf_pkthdr_rcvif(m) == NULL) {
		(void)mbuf_pkthdr_setrcvif(m, ifp);
	}
	errno_t err = proto_input(protocol, m);
	if (err != 0) {
		if (ifp != NULL) {
			ifnet_stat_increment_in(ifp, 0, 0, 1);
		}
		mbuf_freem(m);
	}
	return 0;
}

static errno_t
pdp_proto_pre_output(ifnet_t ifp __unused, protocol_family_t protocol,
    mbuf_t *m __unused, const struct sockaddr *dest __unused, void *route __unused,
#ifdef IFNET_FRAME_TYPE_RW_T
    IFNET_FRAME_TYPE_RW_T frame_type, IFNET_LLADDR_RW_T link_layer_dest __unused
#else
    char *frame_type, char *link_layer_dest __unused
#endif
    )
{
	if (frame_type != NULL) {
		memcpy(frame_type, &protocol, sizeof(protocol));
	}
	return 0;
}

static errno_t
pdp_attach_proto(ifnet_t ifp, protocol_family_t protocol_family)
{
	struct ifnet_attach_proto_param param;
	errno_t err;

	if (protocol_family != PF_INET && protocol_family != PF_INET6) {
		return EPROTONOSUPPORT;
	}
	memset(&param, 0, sizeof(param));
	param.input = pdp_proto_input;
	param.pre_output = pdp_proto_pre_output;
	err = ifnet_attach_protocol(ifp, protocol_family, &param);
	if (err != 0 && err != EEXIST) {
		printf("ONEIOS PDP: ifnet_attach_protocol(%d) failed (%d)\n", protocol_family, err);
	}
	return err;
}

static errno_t
pdp_demux(ifnet_t ifp __unused, mbuf_t m, char *frame_header __unused, protocol_family_t *proto_family)
{
	uint8_t first = 0;
	uint8_t ver;

	if (!m || !proto_family) {
		return EINVAL;
	}
	if (mbuf_len(m) >= 1u) {
		first = *(const uint8_t *)mbuf_data(m);
	} else if (mbuf_pkthdr_len(m) < 1u || mbuf_copydata(m, 0, 1, &first) != 0) {
		return ENOENT;
	}
	ver = (uint8_t)(first >> 4);
	if (ver == 4u) {
		*proto_family = PF_INET;
		return 0;
	}
	if (ver == 6u) {
		*proto_family = PF_INET6;
		return 0;
	}
	return ENOENT;
}

static errno_t
pdp_add_proto(ifnet_t ifp __unused, protocol_family_t proto_family,
    const struct ifnet_demux_desc *demux_array __unused, u_int32_t demux_count __unused)
{
	if (proto_family == PF_INET || proto_family == PF_INET6) {
		return 0;
	}
	return EPROTONOSUPPORT;
}

static errno_t
pdp_del_proto(ifnet_t ifp __unused, protocol_family_t proto_family)
{
	if (proto_family == PF_INET || proto_family == PF_INET6) {
		return 0;
	}
	return EPROTONOSUPPORT;
}

static errno_t
pdp_ioctl(ifnet_t ifp, unsigned long cmd, void *data)
{
	switch (cmd) {
	case SIOCSIFFLAGS: {
		uint16_t flags = ifnet_flags(ifp);
		if (flags & IFF_UP) {
			ifnet_set_flags(ifp, IFF_RUNNING, IFF_RUNNING);
		} else {
			ifnet_set_flags(ifp, 0, IFF_RUNNING);
		}
		return 0;
	}
	case SIOCSIFMTU: {
		struct ifreq *ifr = (struct ifreq *)data;
		if (!ifr || ifr->ifr_mtu < 576 || ifr->ifr_mtu > 1500) {
			return EINVAL;
		}
		return ifnet_set_mtu(ifp, (uint32_t)ifr->ifr_mtu);
	}
	case SIOCGIFMEDIA:
		/* SIOCGIFMEDIA64 shares the same encoded value on LP64 arm64 XNU. */
		return EOPNOTSUPP;
	case SIOCADDMULTI:
	case SIOCDELMULTI:
	case SIOCAIFADDR:
	case SIOCDIFADDR:
	case SIOCSIFADDR:
		return 0;
	default:
		return EOPNOTSUPP;
	}
}

static void
pdp_detach(ifnet_t ifp)
{
	lck_mtx_lock(&pdp_lock);
	if (pdp.ifp == ifp) {
		pdp.ifp = NULL;
		pdp.ready = false;
	}
	lck_mtx_unlock(&pdp_lock);
	if (ifp) {
		ifnet_release(ifp);
	}
}

static void
oneios_pdp_on_config(const struct ob_cell_pdp_config *cfg)
{
	ifnet_t ifp = NULL;
	bool link_up;
	uint16_t mtu;

	if (!cfg) {
		return;
	}
	link_up = (cfg->flags & OB_CELL_PDP_FLAG_LINK_UP) != 0u;
	mtu = cfg->mtu;
	if (mtu < 576u || mtu > 1500u) {
		mtu = 1430u;
	}

	lck_mtx_lock(&pdp_lock);
	pdp.link_up = link_up;
	ifp = pdp.ifp;
	if (ifp != NULL && ifnet_reference(ifp) != 0) {
		ifp = NULL;
	}
	lck_mtx_unlock(&pdp_lock);

	if (ifp != NULL) {
		(void)ifnet_set_mtu(ifp, mtu);
		if (link_up) {
			(void)ifnet_set_flags(ifp, IFF_UP | IFF_RUNNING, IFF_UP | IFF_RUNNING);
		} else {
			(void)ifnet_set_flags(ifp, 0, IFF_RUNNING);
		}
		ifnet_release(ifp);
	}
}

static void
pdp_rx_packet(const void *frame, unsigned length)
{
	ifnet_t ifp = NULL;
	unsigned int chunks = 1;
	mbuf_t m = NULL;
	uint8_t ver;

	if (!frame || length < OEV_RAW_IP_MIN || length > OEV_RAW_IP_MAX) {
		return;
	}
	ver = ((const uint8_t *)frame)[0] >> 4;
	if (ver != 4u && ver != 6u) {
		return;
	}

	lck_mtx_lock(&pdp_lock);
	if (pdp.ready && pdp.ifp != NULL && ifnet_reference(pdp.ifp) == 0) {
		ifp = pdp.ifp;
	}
	lck_mtx_unlock(&pdp_lock);
	if (!ifp) {
		return;
	}

	if (mbuf_allocpacket(MBUF_DONTWAIT, length, &chunks, &m) != 0 || m == NULL) {
		ifnet_stat_increment_in(ifp, 0, 0, 1);
		ifnet_release(ifp);
		return;
	}
	if (mbuf_copyback(m, 0, length, frame, MBUF_DONTWAIT) != 0) {
		mbuf_freem(m);
		ifnet_stat_increment_in(ifp, 0, 0, 1);
		ifnet_release(ifp);
		return;
	}
	mbuf_pkthdr_setlen(m, length);
	(void)mbuf_pkthdr_setrcvif(m, ifp);
	bpf_tap_in(ifp, DLT_RAW, m, NULL, 0);
	mbuf_pkthdr_setheader(m, mbuf_data(m));

	struct ifnet_stat_increment_param inc = {0};
	inc.packets_in = 1;
	inc.bytes_in = (uint32_t)length;
	(void)ifnet_input(ifp, m, &inc);
	ifnet_release(ifp);
}

static void
pdp_virtio_link(bool link_up)
{
	ifnet_t ifp = NULL;

	lck_mtx_lock(&pdp_lock);
	pdp.link_up = link_up;
	if (pdp.ifp != NULL && ifnet_reference(pdp.ifp) == 0) {
		ifp = pdp.ifp;
	}
	lck_mtx_unlock(&pdp_lock);

	if (ifp != NULL) {
		if (link_up) {
			(void)ifnet_set_flags(ifp, IFF_UP | IFF_RUNNING, IFF_UP | IFF_RUNNING);
		} else {
			(void)ifnet_set_flags(ifp, 0, IFF_RUNNING);
		}
		ifnet_release(ifp);
	}
}

static int
pdp_virtio_attach(const uint8_t mac[6] __unused, bool link_up)
{
	struct ifnet_init_eparams p;
	struct ob_cell_pdp_config cfg;
	ifnet_t ifp = NULL;
	errno_t err;
	uint32_t mtu = 1430u;

	memset(&p, 0, sizeof(p));
	p.ver = IFNET_INIT_CURRENT_VERSION;
	p.len = sizeof(p);
	p.flags = IFNET_INIT_LEGACY;
	p.name = "pdp_ip";
	p.unit = 0;
	p.family = IFNET_FAMILY_CELLULAR;
	p.type = IFT_CELLULAR;
	p.output = pdp_output;
	p.demux = pdp_demux;
	p.add_proto = pdp_add_proto;
	p.del_proto = pdp_del_proto;
	p.ioctl = pdp_ioctl;
	p.detach = pdp_detach;
	p.framer_extended = pdp_framer;

	err = ifnet_allocate_extended(&p, &ifp);
	if (err != 0 || ifp == NULL) {
		printf("ONEIOS PDP: ifnet_allocate_extended failed (%d)\n", err);
		return -1;
	}

	ifnet_set_flags(ifp, IFF_POINTOPOINT | IFF_MULTICAST | IFF_NOARP, 0xffff);
	ifnet_set_eflags(ifp, IFEF_EXPENSIVE | IFEF_NOAUTOIPV6LL | IFEF_NOACKPRI,
	    IFEF_EXPENSIVE | IFEF_NOAUTOIPV6LL | IFEF_NOACKPRI);
	if (oneios_cell_copy_pdp_config(&cfg)) {
		if (cfg.mtu >= 576u && cfg.mtu <= 1500u) {
			mtu = cfg.mtu;
		}
		if ((cfg.flags & OB_CELL_PDP_FLAG_LINK_UP) != 0u) {
			link_up = true;
		}
	}
	ifnet_set_mtu(ifp, mtu);
	ifnet_set_hdrlen(ifp, 0);
	ifnet_set_addrlen(ifp, 0);
	ifnet_set_baudrate(ifp, 1000000000ULL);

	err = ifnet_attach(ifp, NULL);
	if (err != 0) {
		printf("ONEIOS PDP: ifnet_attach failed (%d)\n", err);
		ifnet_release(ifp);
		return -1;
	}
	bpf_attach(ifp, DLT_RAW, 0, NULL, NULL);
	ifnet_set_flags(ifp, IFF_UP | (link_up ? IFF_RUNNING : 0), IFF_UP | IFF_RUNNING);

	lck_mtx_lock(&pdp_lock);
	pdp.ifp = ifp;
	pdp.link_up = link_up;
	pdp.ready = true;
	lck_mtx_unlock(&pdp_lock);

	printf("ONEIOS PDP: pdp_ip0 attached (IFT_CELLULAR, IFNET_FAMILY_CELLULAR, IFEF_EXPENSIVE, MTU %u)\n", mtu);
	return 0;
}

bool
oneios_pdp_active(void)
{
	return pdp.ready;
}

static void
oneios_pdp_net_init(void)
{
	errno_t err4 = proto_register_plumber(PF_INET, IFNET_FAMILY_CELLULAR, pdp_attach_proto, NULL);
	errno_t err6 = proto_register_plumber(PF_INET6, IFNET_FAMILY_CELLULAR, pdp_attach_proto, NULL);
	if (err4 != 0 && err4 != EEXIST) {
		printf("ONEIOS PDP: proto_register_plumber(PF_INET) failed (%d)\n", err4);
	}
	if (err6 != 0 && err6 != EEXIST) {
		printf("ONEIOS PDP: proto_register_plumber(PF_INET6) failed (%d)\n", err6);
	}
	if ((err4 == 0 || err4 == EEXIST) && (err6 == 0 || err6 == EEXIST)) {
		printf("ONEIOS PDP: registered IFNET_FAMILY_CELLULAR plumber (PF_INET/PF_INET6)\n");
	}
	oneios_pdp_register_config_cb(oneios_pdp_on_config);
	oneios_eth_virtio_set_raw_ip(true);
	oneios_eth_virtio_start(pdp_virtio_attach, pdp_rx_packet, pdp_virtio_link);
}

void
oneios_pdp_start(void)
{
	static bool tried;
	uint32_t enabled = 0;
	errno_t err;

	if (tried) {
		return;
	}
	tried = true;
	(void)PE_parse_boot_argn("oneios-pdp", &enabled, sizeof(enabled));
	if (enabled == 0) {
		return;
	}
	err = net_init_add(oneios_pdp_net_init);
	if (err == EALREADY) {
		oneios_pdp_net_init();
	} else if (err != 0) {
		printf("ONEIOS PDP: net_init_add failed (%d)\n", err);
	}
}
