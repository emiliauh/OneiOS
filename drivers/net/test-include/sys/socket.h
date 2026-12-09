#ifndef ONEIOS_PDP_TEST_SYS_SOCKET_H
#define ONEIOS_PDP_TEST_SYS_SOCKET_H
#ifndef PF_INET
#define PF_INET 2
#endif
#ifndef PF_INET6
#define PF_INET6 30
#endif
struct sockaddr {
	uint8_t sa_len;
	uint8_t sa_family;
	char sa_data[14];
};
#endif
