/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Host unit tests for Stage 3 en1 virtio-net header layout, MAC/status config register
 * decoding (VIRTIO_NET_F_STATUS), and RX/TX frame length validation.
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "oneios_eth_virtio.h"

int
main(void)
{
	const uint32_t w0 = 0x44332211u;
	const uint32_t w1_down = 0x00006655u;
	const uint32_t w1_up = 0x00016655u;
	uint8_t mac[6] = {0};

	oev_decode_mac(w0, w1_down, mac);
	assert(mac[0] == 0x11 && mac[1] == 0x22 && mac[2] == 0x33 &&
	    mac[3] == 0x44 && mac[4] == 0x55 && mac[5] == 0x66);
	assert(!oev_cfg_link_up(w1_down, true));
	assert(oev_cfg_link_up(w1_up, true));
	assert(oev_cfg_link_up(w1_down, false));

	uint32_t payload = 0;
	assert(!oev_valid_frame_len(0, &payload));
	assert(!oev_valid_frame_len(OEV_HDR_BYTES + OEV_FRAME_MIN - 1u, &payload));
	assert(oev_valid_frame_len(OEV_HDR_BYTES + OEV_FRAME_MIN, &payload) && payload == OEV_FRAME_MIN);
	assert(oev_valid_frame_len(OEV_HDR_BYTES + OEV_FRAME_MAX, &payload) && payload == OEV_FRAME_MAX);
	assert(!oev_valid_frame_len(OEV_HDR_BYTES + OEV_FRAME_MAX + 1u, &payload));

	printf("drivers/net: eth virtio layout and status decode ok\n");
	return 0;
}
