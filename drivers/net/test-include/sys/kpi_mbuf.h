#ifndef ONEIOS_PDP_TEST_SYS_MBUF_H
#define ONEIOS_PDP_TEST_SYS_MBUF_H
#include <sys/param.h>
#define MBUF_DONTWAIT 1
struct test_ifnet;
typedef struct test_ifnet *ifnet_t;
struct test_mbuf;
typedef struct test_mbuf *mbuf_t;
size_t mbuf_pkthdr_len(mbuf_t m);
void mbuf_pkthdr_setlen(mbuf_t m, size_t len);
ifnet_t mbuf_pkthdr_rcvif(const mbuf_t mbuf);
errno_t mbuf_pkthdr_setrcvif(mbuf_t mbuf, ifnet_t ifp);
void mbuf_pkthdr_setheader(mbuf_t m, void *hdr);
size_t mbuf_len(mbuf_t m);
void *mbuf_data(mbuf_t m);
errno_t mbuf_copydata(mbuf_t m, size_t off, size_t len, void *out);
errno_t mbuf_copyback(mbuf_t m, size_t off, size_t len, const void *data, int how);
errno_t mbuf_allocpacket(int how, size_t len, unsigned int *maxchunks, mbuf_t *m);
void mbuf_freem(mbuf_t m);
mbuf_t mbuf_nextpkt(const mbuf_t m);
void mbuf_setnextpkt(mbuf_t m, mbuf_t next);
#endif
