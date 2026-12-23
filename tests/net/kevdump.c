/*
 * kevdump [seconds]: open a kernel event socket (PF_SYSTEM, SYSPROTO_EVENT), listen for the network events (vendor Apple, class network) and print each one:
 * header fields, the interface of net_event_data and the addresses of the IPv4 / IPv6 events.  Built as a Mach-O on the Mac VM; run on pearOS while an
 * interface changes.  BSD-2-Clause, pearOS.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/kern_event.h>
#include <sys/sys_domain.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int
main(int argc, char **argv)
{
	int secs = argc > 1 ? atoi(argv[1]) : 5;
	int s = socket(PF_SYSTEM, SOCK_RAW, SYSPROTO_EVENT);
	struct kev_request req = { KEV_VENDOR_APPLE, KEV_NETWORK_CLASS, KEV_ANY_SUBCLASS };
	time_t end = time(NULL) + secs;
	char buf[1024];

	if (s < 0) {
		perror("socket");
		return 1;
	}
	if (ioctl(s, SIOCSKEVFILT, &req) < 0) {
		perror("SIOCSKEVFILT");
		return 1;
	}
	uint32_t id = 0;
	printf("SIOCGKEVID: %d\n", ioctl(s, SIOCGKEVID, &id));
	setvbuf(stdout, NULL, _IOLBF, 0);
	printf("ready\n");
	while (time(NULL) < end) {
		struct pollfd p = { s, POLLIN, 0 };
		if (poll(&p, 1, 500) <= 0)
			continue;
		ssize_t n = recv(s, buf, sizeof(buf), 0);
		if (n < (ssize_t)KEV_MSG_HEADER_SIZE)
			continue;
		struct kern_event_msg *m = (struct kern_event_msg *)buf;
		printf("event total=%u vendor=%u class=%u sub=%u code=%u n=%zd", m->total_size, m->vendor_code, m->kev_class, m->kev_subclass, m->event_code, n);
		if (m->kev_subclass == KEV_DL_SUBCLASS || m->kev_subclass == KEV_INET_SUBCLASS || m->kev_subclass == KEV_INET6_SUBCLASS) {
			char *d = (char *)m->event_data;
			printf(" if=%.16s family=%u unit=%u", d, *(uint32_t *)(d + 16), *(uint32_t *)(d + 20));
			if (m->kev_subclass == KEV_INET_SUBCLASS) {
				char a[32];
				inet_ntop(AF_INET, d + 24, a, sizeof(a));
				printf(" addr=%s", a);
				inet_ntop(AF_INET, d + 28 + 8, a, sizeof(a));
				printf(" mask=%s", a);
			} else if (m->kev_subclass == KEV_INET6_SUBCLASS) {
				char a[64];
				inet_ntop(AF_INET6, d + 24 + 8, a, sizeof(a));
				printf(" addr6=%s plen=%u", a, *(uint32_t *)(d + 24 + 4 * 28));
			}
		}
		printf("\n");
	}
	return 0;
}
