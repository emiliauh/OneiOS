#ifndef ONEIOS_PDP_TEST_NET_KPI_INTERFACE_H
#define ONEIOS_PDP_TEST_NET_KPI_INTERFACE_H
#include <sys/param.h>
#include <sys/kpi_mbuf.h>
#include <sys/socket.h>
#include <net/if.h>

struct test_ifnet;
typedef struct test_ifnet *ifnet_t;
typedef u_int32_t ifnet_family_t;
typedef u_int32_t protocol_family_t;

enum {
	IFNET_FAMILY_ANY = 0,
	IFNET_FAMILY_CELLULAR = 15,
};

#define IFNET_INIT_CURRENT_VERSION 2
#define IFNET_INIT_LEGACY          0x80000000u

#define IFNET_LLADDR_T        const char *
#define IFNET_FRAME_TYPE_T    const char *
#define IFNET_LLADDR_RW_T     char *
#define IFNET_FRAME_TYPE_RW_T char *

struct kev_msg;
struct sockaddr_dl;
struct ifnet_demux_desc {
	u_int32_t type;
	void     *data;
	u_int32_t datalen;
};

typedef errno_t (*ifnet_output_func)(ifnet_t interface, mbuf_t data);
typedef errno_t (*ifnet_demux_func)(ifnet_t interface, mbuf_t packet, char *frame_header, protocol_family_t *protocol_family);
typedef errno_t (*ifnet_add_proto_func)(ifnet_t interface, protocol_family_t protocol_family,
    const struct ifnet_demux_desc *demux_array, u_int32_t demux_count);
typedef errno_t (*ifnet_del_proto_func)(ifnet_t interface, protocol_family_t protocol_family);
typedef errno_t (*ifnet_ioctl_func)(ifnet_t interface, unsigned long cmd, void *data);
typedef void (*ifnet_detached_func)(ifnet_t interface);
typedef errno_t (*ifnet_framer_extended_func)(ifnet_t interface, mbuf_t *packet, const struct sockaddr *dest,
    IFNET_LLADDR_T dest_linkaddr, IFNET_FRAME_TYPE_T frame_type, u_int32_t *prepend_len, u_int32_t *postpend_len);

struct ifnet_init_eparams {
	u_int32_t ver;
	u_int32_t len;
	u_int32_t flags;
	const char *name;
	u_int32_t unit;
	ifnet_family_t family;
	u_int32_t type;
	ifnet_output_func output;
	ifnet_demux_func demux;
	ifnet_add_proto_func add_proto;
	ifnet_del_proto_func del_proto;
	ifnet_ioctl_func ioctl;
	ifnet_detached_func detach;
	ifnet_framer_extended_func framer_extended;
};

struct ifnet_stat_increment_param {
	u_int32_t packets_in;
	u_int32_t bytes_in;
	u_int32_t errors_in;
	u_int32_t packets_out;
	u_int32_t bytes_out;
	u_int32_t errors_out;
	u_int32_t collisions;
	u_int32_t dropped;
};

typedef errno_t (*proto_media_input)(ifnet_t ifp, protocol_family_t protocol, mbuf_t packet, char *header);
typedef errno_t (*proto_media_preout)(ifnet_t ifp, protocol_family_t protocol, mbuf_t *packet,
    const struct sockaddr *dest, void *route, IFNET_FRAME_TYPE_RW_T frame_type, IFNET_LLADDR_RW_T link_layer_dest);
typedef void (*proto_media_event)(ifnet_t ifp, protocol_family_t protocol, const struct kev_msg *event);
typedef errno_t (*proto_media_ioctl)(ifnet_t ifp, protocol_family_t protocol, unsigned long command, void *argument);
typedef errno_t (*proto_media_detached)(ifnet_t ifp, protocol_family_t protocol);
typedef errno_t (*proto_media_resolve_multi)(ifnet_t ifp, const struct sockaddr *proto_addr,
    struct sockaddr_dl *out_ll, size_t ll_len);
typedef errno_t (*proto_media_send_arp)(ifnet_t ifp, u_short arpop, const struct sockaddr_dl *sender_hw,
    const struct sockaddr *sender_proto, const struct sockaddr_dl *target_hw, const struct sockaddr *target_proto);

struct ifnet_attach_proto_param {
	struct ifnet_demux_desc *demux_array;
	u_int32_t                demux_count;
	proto_media_input        input;
	proto_media_preout       pre_output;
	proto_media_event        event;
	proto_media_ioctl        ioctl;
	proto_media_detached     detached;
	proto_media_resolve_multi resolve;
	proto_media_send_arp     send_arp;
};

errno_t ifnet_allocate_extended(const struct ifnet_init_eparams *init, ifnet_t *interface);
errno_t ifnet_attach(ifnet_t interface, const struct sockaddr_dl *ll_addr);
errno_t ifnet_reference(ifnet_t interface);
errno_t ifnet_release(ifnet_t interface);
errno_t ifnet_set_flags(ifnet_t interface, u_int16_t new_flags, u_int16_t mask);
u_int16_t ifnet_flags(ifnet_t interface);
errno_t ifnet_set_eflags(ifnet_t interface, u_int32_t new_flags, u_int32_t mask);
errno_t ifnet_set_mtu(ifnet_t interface, u_int32_t mtu);
errno_t ifnet_set_hdrlen(ifnet_t interface, u_int8_t hdrlen);
errno_t ifnet_set_addrlen(ifnet_t interface, u_int8_t addrlen);
errno_t ifnet_set_baudrate(ifnet_t interface, u_int64_t baudrate);
errno_t ifnet_stat_increment_out(ifnet_t interface, u_int32_t packets_out, u_int32_t bytes_out, u_int32_t errors_out);
errno_t ifnet_stat_increment_in(ifnet_t interface, u_int32_t packets_in, u_int32_t bytes_in, u_int32_t errors_in);
errno_t ifnet_input(ifnet_t interface, mbuf_t first_packet, const struct ifnet_stat_increment_param *stats);
errno_t ifnet_attach_protocol(ifnet_t interface, protocol_family_t protocol_family,
    const struct ifnet_attach_proto_param *proto_details);
#endif
