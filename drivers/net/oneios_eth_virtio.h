/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * VirtIO-MMIO Ethernet transport interface for Stage 3 en1 (drivers/net/oneios_eth_virtio.c ->
 * kernel/patches/oneios-hosted/net/OneiOSEthernet.cpp, paired with runtime/bridges/devices/virtio_net.rs
 * at /arm-io/ethernet, compatible "oneios,ethernet").
 */
#ifndef ONEIOS_ETH_VIRTIO_H
#define ONEIOS_ETH_VIRTIO_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
	OEV_SLOTS = 64u,
	OEV_HDR_BYTES = 12u,
	OEV_FRAME_MIN = 14u,
	OEV_FRAME_MAX = 1514u,
	OEV_RAW_IP_MIN = 20u,
	OEV_BUF_BYTES = 2048u,
	OEV_RAW_IP_MAX = OEV_BUF_BYTES - OEV_HDR_BYTES,
	OEV_VIRTIO_MAGIC = 0x74726976u,
	OEV_VIRTIO_VERSION = 2u,
	OEV_VIRTIO_DEVICE_ID = 1u,
	OEV_ISR_QUEUE = 1u,
	OEV_ISR_CONFIG = 2u,
	OEV_S_LINK_UP = 1u,
};

#define OEV_F_MAC       (UINT64_C(1) << 5)
#define OEV_F_STATUS    (UINT64_C(1) << 16)
#define OEV_F_VERSION_1 (UINT64_C(1) << 32)

struct oev_net_hdr {
	uint8_t flags;
	uint8_t gso_type;
	uint16_t hdr_len;
	uint16_t gso_size;
	uint16_t csum_start;
	uint16_t csum_offset;
	uint16_t num_buffers;
};

_Static_assert(sizeof(struct oev_net_hdr) == OEV_HDR_BYTES, "virtio_net_hdr_v1 must be 12 bytes");
_Static_assert(OEV_HDR_BYTES + OEV_FRAME_MAX <= OEV_BUF_BYTES, "DMA buffer must fit header and MTU frame");
_Static_assert(OEV_SLOTS * 16u <= 1024u, "64 descriptors must fit before avail ring at 1024");
_Static_assert(4u + OEV_SLOTS * 2u <= 1024u, "64 avail entries must fit before used ring at 2048");
_Static_assert(4u + OEV_SLOTS * 8u <= 2048u, "64 used entries must fit inside 4 KiB queue page");

static inline bool
oev_cfg_link_up(uint32_t cfg_word_at_4, bool has_status)
{
	return !has_status || (((cfg_word_at_4 >> 16) & OEV_S_LINK_UP) != 0);
}

static inline void
oev_decode_mac(uint32_t cfg_word_at_0, uint32_t cfg_word_at_4, uint8_t mac_out[6])
{
	mac_out[0] = (uint8_t)(cfg_word_at_0 & 0xffu);
	mac_out[1] = (uint8_t)((cfg_word_at_0 >> 8) & 0xffu);
	mac_out[2] = (uint8_t)((cfg_word_at_0 >> 16) & 0xffu);
	mac_out[3] = (uint8_t)((cfg_word_at_0 >> 24) & 0xffu);
	mac_out[4] = (uint8_t)(cfg_word_at_4 & 0xffu);
	mac_out[5] = (uint8_t)((cfg_word_at_4 >> 8) & 0xffu);
}

static inline bool
oev_valid_frame_len(uint32_t total_written, uint32_t *payload_len)
{
	if (total_written < OEV_HDR_BYTES + OEV_FRAME_MIN ||
	    total_written > OEV_HDR_BYTES + OEV_FRAME_MAX) {
		return false;
	}
	*payload_len = total_written - OEV_HDR_BYTES;
	return true;
}

static inline bool
oev_valid_raw_ip_len(uint32_t total_written, uint32_t *payload_len)
{
	if (total_written < OEV_HDR_BYTES + OEV_RAW_IP_MIN ||
	    total_written > OEV_BUF_BYTES) {
		return false;
	}
	*payload_len = total_written - OEV_HDR_BYTES;
	return true;
}

typedef int (*oev_attach_fn)(const uint8_t mac[6], bool link_up);
typedef void (*oev_input_fn)(const void *frame, unsigned length);
typedef void (*oev_link_fn)(bool link_up);

bool oneios_eth_virtio_present(void);
void oneios_eth_virtio_set_raw_ip(bool raw_ip);
void oneios_eth_virtio_start(oev_attach_fn attach_cb, oev_input_fn input_cb, oev_link_fn link_cb);
int oneios_eth_virtio_tx(const void *frame, unsigned length);

#ifdef __cplusplus
}
#endif

#endif /* ONEIOS_ETH_VIRTIO_H */
