#ifndef ONEIOS_PDP_TEST_NET_BPF_H
#define ONEIOS_PDP_TEST_NET_BPF_H
#include <net/kpi_interface.h>
#define DLT_RAW 12
errno_t bpf_attach(ifnet_t ifp, u_int32_t dlt, u_int32_t hdrlen, void *send, void *tap);
void bpf_tap_out(ifnet_t ifp, u_int32_t dlt, mbuf_t m, void *hdr, size_t hlen);
void bpf_tap_in(ifnet_t ifp, u_int32_t dlt, mbuf_t m, void *hdr, size_t hlen);
#endif
