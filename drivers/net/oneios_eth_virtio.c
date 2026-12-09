// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Guest VirtIO-MMIO Ethernet transport for Stage 3 en1 at /arm-io/ethernet (compatible "oneios,ethernet"),
// talking to runtime/bridges/devices/virtio_net.rs on xnuhost.
// Follows drivers/bridge/OneiOSBridge.c (UniXNU-droidvm MMIO layout, single-load/store register traps,
// contiguous kmem_alloc_contig page layout, level SPI worker with polling guard).
//
// oneios-eth=0 leaves the device untouched; an absent /arm-io/ethernet DT node stays inert.
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/misc_protos.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <machine/machine_routines.h>
#include <pexpert/device_tree.h>
#include <pexpert/pexpert.h>
#include <vm/vm_kern_xnu.h>

#include "oneios_eth_virtio.h"

extern void IOSleep(unsigned milliseconds);
extern void delay(int usec);
extern uint64_t kvtophys(vm_offset_t va);
extern int armcpu_spi_attach(uint32_t intid, bool edge, void (*handler)(void *), void *context,
    uint32_t *readback, uint64_t *router);

enum {
	OEV_QUEUE_RX = 0,
	OEV_QUEUE_TX = 1,
	OEV_POLL_MS = 10,
	OEV_GUARD_MS = 20,
	VIRTQ_DESC_F_WRITE = 2,
	VIRTQ_AVAIL_F_NO_INTERRUPT = 1,
};

struct oev_desc {
	uint64_t address;
	uint32_t length;
	uint16_t flags;
	uint16_t next;
};
_Static_assert(sizeof(struct oev_desc) == 16, "virtq_desc wire layout");

static struct {
	uintptr_t registers;
	vm_offset_t region;
	uint64_t region_pa;
	uint8_t *rx_ring;
	uint8_t *tx_ring;
	uint8_t (*rx_data)[OEV_BUF_BYTES];
	uint8_t (*tx_data)[OEV_BUF_BYTES];
	uint16_t rx_used;
	uint16_t tx_head;
	bool up;
	bool interrupt;
	bool has_status;
	bool link_up;
	bool raw_ip;
	uint8_t mac[6];
	oev_attach_fn on_attach;
	oev_input_fn on_input;
	oev_link_fn on_link;
	uint32_t cfg_pending;
	uint64_t irq_count;
} oev;

static LCK_GRP_DECLARE(oev_group, "oneios_eth");
static LCK_MTX_DECLARE(oev_tx_lock, &oev_group);

volatile uint32_t oneios_eth_stage;       // 1 found, 2 mapped, 3 up, 4 worker, 5 attached
volatile uint64_t oneios_eth_counts[4];   // tx, rx, dropped/tx-err, irqs

// Single-instruction register loads/stores with plain base register for xnuhost's MMIO decoder.
static uint32_t
oev_read32(unsigned offset)
{
	uint32_t value;
	__asm__ volatile("ldr %w0, [%1]" : "=r"(value) : "r"(oev.registers + offset) : "memory");
	return value;
}

static void
oev_write32(unsigned offset, uint32_t value)
{
	__asm__ volatile("str %w0, [%1]\n\tdsb oshst" :: "r"(value), "r"(oev.registers + offset) : "memory");
}

static void
oev_write64(unsigned offset, uint64_t value)
{
	oev_write32(offset, (uint32_t)value);
	oev_write32(offset + 4, (uint32_t)(value >> 32));
}

static inline void
oev_barrier(void)
{
	__asm__ volatile("dmb osh" ::: "memory");
}

static uint64_t
oev_pa(const void *p)
{
	return oev.region_pa + ((vm_offset_t)p - oev.region);
}

static bool
oev_buffers(void)
{
	const uint64_t size = 2 * 4096 + 2 * (uint64_t)OEV_SLOTS * OEV_BUF_BYTES;
	vm_offset_t address = 0;
	if (oev.region) {
		return true;
	}
	if (kmem_alloc_contig(kernel_map, &address, size, 0, 0, 0,
	    KMA_KOBJECT | KMA_ZERO | KMA_PERMANENT, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
		return false;
	}
	oev.region = address;
	oev.region_pa = kvtophys(address);
	uint8_t *at = (uint8_t *)address;
	oev.rx_ring = at;
	oev.tx_ring = at + 4096;
	oev.rx_data = (uint8_t (*)[OEV_BUF_BYTES])(at + 2 * 4096);
	oev.tx_data = (uint8_t (*)[OEV_BUF_BYTES])(at + 2 * 4096 + (uint64_t)OEV_SLOTS * OEV_BUF_BYTES);
	return true;
}

static bool
oev_reset(void)
{
	oev_write32(0x70, 0);
	for (unsigned waited = 0; oev_read32(0x70); ++waited) {
		if (waited > 1000) {
			return false;
		}
		delay(1);
	}
	return true;
}

static bool
oev_queue(unsigned queue, uint8_t *page)
{
	oev_write32(0x30, queue);
	if (oev_read32(0x44) || oev_read32(0x34) < OEV_SLOTS) {
		return false;
	}
	memset(page, 0, 4096);
	*(volatile uint16_t *)(page + 1024) = VIRTQ_AVAIL_F_NO_INTERRUPT;
	uint64_t physical = oev_pa(page);
	oev_barrier();
	oev_write32(0x38, OEV_SLOTS);
	oev_write64(0x80, physical);
	oev_write64(0x90, physical + 1024);
	oev_write64(0xa0, physical + 2048);
	oev_write32(0x44, 1);
	return true;
}

static const char *
oev_bring_up(void)
{
	if (!oev_reset()) {
		return "reset";
	}
	oev_write32(0x70, 1);
	oev_write32(0x70, 3);
	oev_write32(0x14, 0);
	uint32_t f0 = oev_read32(0x10);
	oev_write32(0x14, 1);
	uint32_t f1 = oev_read32(0x10);
	if (!(f1 & (uint32_t)(OEV_F_VERSION_1 >> 32))) {
		return "no VIRTIO_F_VERSION_1";
	}
	if (!(f0 & (uint32_t)OEV_F_MAC)) {
		return "no VIRTIO_NET_F_MAC";
	}
	uint32_t want_f0 = (uint32_t)OEV_F_MAC;
	oev.has_status = (f0 & (uint32_t)OEV_F_STATUS) != 0;
	if (oev.has_status) {
		want_f0 |= (uint32_t)OEV_F_STATUS;
	}
	oev_write32(0x24, 0);
	oev_write32(0x20, want_f0);
	oev_write32(0x24, 1);
	oev_write32(0x20, 1);
	oev_write32(0x70, 11);
	if (!(oev_read32(0x70) & 8)) {
		return "features refused";
	}
	uint32_t w0 = oev_read32(0x100);
	uint32_t w1 = oev_read32(0x104);
	oev_decode_mac(w0, w1, oev.mac);
	oev.link_up = oev_cfg_link_up(w1, oev.has_status);

	if (!oev_queue(OEV_QUEUE_RX, oev.rx_ring)) {
		return "receive queue";
	}
	if (!oev_queue(OEV_QUEUE_TX, oev.tx_ring)) {
		return "transmit queue";
	}
	struct oev_desc *descriptors = (struct oev_desc *)oev.rx_ring;
	volatile uint16_t *available = (volatile uint16_t *)(oev.rx_ring + 1024);
	for (uint16_t i = 0; i < OEV_SLOTS; ++i) {
		descriptors[i] = (struct oev_desc){oev_pa(oev.rx_data[i]), OEV_BUF_BYTES, VIRTQ_DESC_F_WRITE, 0};
		available[2 + i] = i;
	}
	oev_barrier();
	available[1] = OEV_SLOTS;
	oev.rx_used = 0;
	oev.tx_head = 0;
	oev_write32(0x70, 15);
	if ((oev_read32(0x70) & 0x4f) != 15) {
		return "device not ready";
	}
	oev_barrier();
	oev_write32(0x50, OEV_QUEUE_RX);
	return NULL;
}

static bool
oev_rx_has_used(void)
{
	const volatile uint16_t *used = (const volatile uint16_t *)(oev.rx_ring + 2048);
	oev_barrier();
	return used[1] != oev.rx_used;
}

static void
oev_rx_poll(void)
{
	struct oev_desc *descriptors = (struct oev_desc *)oev.rx_ring;
	volatile uint16_t *available = (volatile uint16_t *)(oev.rx_ring + 1024);
	volatile uint16_t *used = (volatile uint16_t *)(oev.rx_ring + 2048);
	const volatile uint32_t *ring = (const volatile uint32_t *)(oev.rx_ring + 2052);
	uint16_t head = available[1];
	unsigned returned = 0;

	/* Ack any pending ISR before draining so a concurrent host RX push cannot be swallowed. */
	uint32_t interrupts = oev_read32(0x60) & (OEV_ISR_QUEUE | OEV_ISR_CONFIG);
	if (interrupts) {
		if (interrupts & OEV_ISR_CONFIG) {
			__atomic_store_n(&oev.cfg_pending, 1u, __ATOMIC_RELEASE);
		}
		oev_write32(0x64, interrupts);
	}
	oev_barrier();

	while (used[1] != oev.rx_used) {
		oev_barrier();
		uint32_t id = ring[(oev.rx_used % OEV_SLOTS) * 2];
		uint32_t written = ring[(oev.rx_used % OEV_SLOTS) * 2 + 1];
		if (id < OEV_SLOTS) {
			uint32_t payload = 0;
			bool raw_ip = __atomic_load_n(&oev.raw_ip, __ATOMIC_ACQUIRE);
			bool len_ok = raw_ip ? oev_valid_raw_ip_len(written, &payload)
			                     : oev_valid_frame_len(written, &payload);
			if (len_ok && oev.on_input != NULL) {
				oneios_eth_counts[1]++;
				oev.on_input(oev.rx_data[id] + OEV_HDR_BYTES, payload);
			}
			descriptors[id] = (struct oev_desc){oev_pa(oev.rx_data[id]), OEV_BUF_BYTES, VIRTQ_DESC_F_WRITE, 0};
			available[2 + (head + returned) % OEV_SLOTS] = (uint16_t)id;
			++returned;
		}
		++oev.rx_used;
	}
	if (returned) {
		oev_barrier();
		available[1] = (uint16_t)(head + returned);
		oev_barrier();
		oev_write32(0x50, OEV_QUEUE_RX);
	}
}

static void
oev_check_link(void)
{
	if (!oev.has_status) {
		return;
	}
	bool next_up = oev_cfg_link_up(oev_read32(0x104), true);
	if (next_up != oev.link_up) {
		oev.link_up = next_up;
		if (oev.on_link != NULL) {
			oev.on_link(next_up);
		}
	}
}

static void
oev_interrupt(void *context)
{
	(void)context;
	uint32_t status = oev_read32(0x60) & (OEV_ISR_QUEUE | OEV_ISR_CONFIG);
	if (status & OEV_ISR_CONFIG) {
		__atomic_store_n(&oev.cfg_pending, 1u, __ATOMIC_RELEASE);
	}
	if (status) {
		oev_write32(0x64, status);
	}
	__atomic_fetch_add(&oev.irq_count, 1u, __ATOMIC_RELAXED);
	oneios_eth_counts[3] = oev.irq_count;
	thread_wakeup_prim((event_t)&oev.irq_count, FALSE, THREAD_AWAKENED);
}

static void
oev_worker(void *parameter, wait_result_t result)
{
	(void)parameter;
	(void)result;
	oneios_eth_stage = 4;
	if (oev.on_attach != NULL && oev.on_attach(oev.mac, oev.link_up) == 0) {
		oneios_eth_stage = 5;
	}
	if (oev.interrupt) {
		*(volatile uint16_t *)(oev.rx_ring + 1024) = 0;
		oev_barrier();
	}
	for (;;) {
		const uint64_t seen = __atomic_load_n(&oev.irq_count, __ATOMIC_RELAXED);
		oev_rx_poll();
		if (!oev.interrupt || __atomic_exchange_n(&oev.cfg_pending, 0u, __ATOMIC_ACQUIRE) != 0) {
			oev_check_link();
		}
		if (!oev.interrupt) {
			IOSleep(OEV_POLL_MS);
			continue;
		}
		uint64_t deadline;
		clock_interval_to_deadline(OEV_GUARD_MS, NSEC_PER_MSEC, &deadline);
		assert_wait_deadline((event_t)&oev.irq_count, THREAD_UNINT, deadline);
		if (__atomic_load_n(&oev.irq_count, __ATOMIC_RELAXED) != seen ||
		    __atomic_load_n(&oev.cfg_pending, __ATOMIC_RELAXED) != 0 ||
		    oev_rx_has_used()) {
			clear_wait(current_thread(), THREAD_AWAKENED);
		} else {
			(void)thread_block(THREAD_CONTINUE_NULL);
		}
	}
}

static bool
oev_dt_matches(DTEntry node, const char *want)
{
	const void *value = NULL;
	unsigned int size = 0;
	if (SecureDTGetProperty(node, "compatible", &value, &size) != kSuccess || !value || size == 0) {
		return false;
	}
	const char *p = (const char *)value;
	size_t remain = size;
	size_t wlen = strlen(want);
	while (remain > 0) {
		size_t len = strnlen(p, remain);
		if (len == wlen && memcmp(p, want, wlen) == 0) {
			return true;
		}
		if (len == remain) {
			break;
		}
		p += len + 1;
		remain -= len + 1;
	}
	return false;
}

void
oneios_eth_virtio_set_raw_ip(bool raw_ip)
{
	__atomic_store_n(&oev.raw_ip, raw_ip, __ATOMIC_RELEASE);
}

int
oneios_eth_virtio_tx(const void *frame, unsigned length)
{
	bool raw_ip = __atomic_load_n(&oev.raw_ip, __ATOMIC_ACQUIRE);
	unsigned min_len = raw_ip ? OEV_RAW_IP_MIN : OEV_FRAME_MIN;
	unsigned max_len = raw_ip ? OEV_RAW_IP_MAX : OEV_FRAME_MAX;

	if (!oev.up || frame == NULL || length < min_len || length > max_len) {
		oneios_eth_counts[2]++;
		return -1;
	}
	lck_mtx_lock(&oev_tx_lock);
	const volatile uint16_t *used = (const volatile uint16_t *)(oev.tx_ring + 2048);
	oev_barrier();
	uint16_t taken = used[1];
	if ((uint16_t)(oev.tx_head - taken) >= OEV_SLOTS) {
		lck_mtx_unlock(&oev_tx_lock);
		oneios_eth_counts[2]++;
		return -1;
	}
	uint16_t slot = oev.tx_head % OEV_SLOTS;
	uint8_t *buffer = oev.tx_data[slot];
	struct oev_net_hdr hdr = {0, 0, 0, 0, 0, 0, 1};
	memcpy(buffer, &hdr, sizeof(hdr));
	memcpy(buffer + sizeof(hdr), frame, length);

	struct oev_desc *descriptors = (struct oev_desc *)oev.tx_ring;
	volatile uint16_t *available = (volatile uint16_t *)(oev.tx_ring + 1024);
	descriptors[slot] = (struct oev_desc){oev_pa(buffer), (uint32_t)(sizeof(hdr) + length), 0, 0};
	available[2 + slot] = slot;
	oev_barrier();
	available[1] = ++oev.tx_head;
	oev_barrier();
	oev_write32(0x50, OEV_QUEUE_TX);
	lck_mtx_unlock(&oev_tx_lock);
	oneios_eth_counts[0]++;
	return 0;
}

bool
oneios_eth_virtio_present(void)
{
	uint32_t enabled = 1;
	DTEntry node;

	(void)PE_parse_boot_argn("oneios-eth", &enabled, sizeof(enabled));
	if (!enabled) {
		return false;
	}
	if (SecureDTLookupEntry(NULL, "/arm-io/ethernet", &node) != kSuccess) {
		return false;
	}
	return oev_dt_matches(node, "oneios,ethernet");
}

void
oneios_eth_virtio_start(oev_attach_fn attach_cb, oev_input_fn input_cb, oev_link_fn link_cb)
{
	static bool tried;
	uint32_t enabled = 1;
	DTEntry armio, node;
	const void *value = NULL;
	unsigned int size = 0;
	uint64_t ranges[3], reg[2];

	if (tried) {
		return;
	}
	tried = true;
	(void)PE_parse_boot_argn("oneios-eth", &enabled, sizeof(enabled));
	if (!enabled) {
		printf("ONEIOS ETH: off: oneios-eth=0\n");
		return;
	}
	if (SecureDTLookupEntry(NULL, "/arm-io", &armio) != kSuccess ||
	    SecureDTGetProperty(armio, "ranges", &value, &size) != kSuccess || size < sizeof(ranges)) {
		return;
	}
	memcpy(ranges, value, sizeof(ranges));
	if (SecureDTLookupEntry(NULL, "/arm-io/ethernet", &node) != kSuccess) {
		return;
	}
	if (!oev_dt_matches(node, "oneios,ethernet")) {
		printf("ONEIOS ETH: off: /arm-io/ethernet is not compatible with oneios,ethernet\n");
		return;
	}
	oneios_eth_stage = 1;
	if (SecureDTGetProperty(node, "reg", &value, &size) != kSuccess || size != sizeof(reg)) {
		return;
	}
	memcpy(reg, value, sizeof(reg));
	if (reg[0] < ranges[0] || reg[1] < 0x108 || reg[1] > ranges[2] ||
	    reg[0] - ranges[0] > ranges[2] - reg[1]) {
		return;
	}
	oev.registers = ml_io_map((vm_offset_t)(reg[0] - ranges[0] + ranges[1]), 0x1000);
	if (!oev.registers ||
	    oev_read32(0x00) != OEV_VIRTIO_MAGIC ||
	    oev_read32(0x04) != OEV_VIRTIO_VERSION ||
	    oev_read32(0x08) != OEV_VIRTIO_DEVICE_ID) {
		printf("ONEIOS ETH: off: no VirtIO net device at /arm-io/ethernet\n");
		return;
	}
	oneios_eth_stage = 2;
	if (!oev_buffers()) {
		printf("ONEIOS ETH: off: no DMA memory for queues\n");
		return;
	}
	const char *why = oev_bring_up();
	if (why != NULL) {
		printf("ONEIOS ETH: off: %s\n", why);
		(void)oev_reset();
		return;
	}
	oneios_eth_stage = 3;
	oev.on_attach = attach_cb;
	oev.on_input = input_cb;
	oev.on_link = link_cb;
	oev.up = true;

	uint32_t intid = 0;
	if ((SecureDTGetProperty(node, "droidvm,intid", &value, &size) == kSuccess && size == sizeof(intid)) ||
	    (SecureDTGetProperty(node, "interrupts", &value, &size) == kSuccess && size == sizeof(intid))) {
		memcpy(&intid, value, sizeof(intid));
		oev.interrupt = armcpu_spi_attach(intid, false, oev_interrupt, NULL, NULL, NULL) == 0;
	}
	thread_t thread;
	if (kernel_thread_start(oev_worker, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	} else {
		printf("ONEIOS ETH: off: no worker thread\n");
	}
}
