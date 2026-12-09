#ifndef ONEIOS_PDP_TEST_NET_IF_H
#define ONEIOS_PDP_TEST_NET_IF_H
#define IFF_UP          0x0001
#define IFF_POINTOPOINT 0x0010
#define IFF_RUNNING     0x0040
#define IFF_NOARP       0x0080
#define IFF_MULTICAST   0x8000
#define IFEF_NOAUTOIPV6LL 0x00002000u
#define IFEF_EXPENSIVE    0x00040000u
#define IFEF_NOACKPRI     0x00400000u
struct ifreq {
	char ifr_name[16];
	int  ifr_mtu;
};
#endif
