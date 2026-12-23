/*
 * rtdump: print the messages that sysctl(CTL_NET, PF_ROUTE, 0, family, op, arg) returns, field by field, in a form that is the same on macOS and on pearOS
 * (the interface names, addresses and counters differ, the shapes must not).  Usage: rtdump [op [family]]   op: 1 DUMP, 2 FLAGS, 3 IFLIST, 6 IFLIST2, 7 DUMP2
 * Built as a Mach-O (on the Mac VM) and run on both systems.  BSD-2-Clause, pearOS.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RT_ROUNDUP(a) ((a) > 0 ? (1 + (((a) - 1) | (sizeof(int) - 1))) : sizeof(int))

static void
addrs(const char *p, const char *end, int mask)
{
	for (int i = 0; i < RTAX_MAX; i++) {
		if (!(mask & (1 << i)))
			continue;
		const struct sockaddr *sa = (const struct sockaddr *)p;
		if (p + 1 > end)
			break;
		printf("    rtax[%d] len=%u fam=%u", i, sa->sa_len, sa->sa_family);
		if (sa->sa_family == AF_LINK) {
			const struct sockaddr_dl *d = (const struct sockaddr_dl *)sa;
			printf(" dl idx=%u type=%u nlen=%u alen=%u slen=%u", d->sdl_index, d->sdl_type, d->sdl_nlen, d->sdl_alen, d->sdl_slen);
		} else if (sa->sa_family == AF_INET) {
			const unsigned char *b = (const unsigned char *)sa + 4;
			printf(" in %u.%u.%u.%u", b[0], b[1], b[2], b[3]);
		} else if (sa->sa_family == AF_INET6) {
			const unsigned char *b = (const unsigned char *)sa + 8;
			printf(" in6 %02x%02x:%02x%02x:..:%02x%02x scope=%u", b[0], b[1], b[2], b[3], b[14], b[15], *(const unsigned *)((const char *)sa + 24));
		}
		printf("\n");
		p += sa->sa_len ? RT_ROUNDUP(sa->sa_len) : sizeof(int);
	}
}

int
main(int argc, char **argv)
{
	int op = argc > 1 ? atoi(argv[1]) : NET_RT_IFLIST, fam = argc > 2 ? atoi(argv[2]) : 0;
	int mib[6] = { CTL_NET, PF_ROUTE, 0, fam, op, 0 };
	size_t n = 0;

	if (sysctl(mib, 6, NULL, &n, NULL, 0) < 0) {
		perror("sysctl estimate");
		return 1;
	}
	char *buf = malloc(n * 2 + 4096);
	size_t len = n * 2 + 4096;
	if (sysctl(mib, 6, buf, &len, NULL, 0) < 0) {
		perror("sysctl");
		return 1;
	}
	printf("estimate>=len: %s\n", n >= len ? "yes" : "no");
	for (char *p = buf; p < buf + len;) {
		struct if_msghdr *m = (struct if_msghdr *)p;
		printf("msg len=%u version=%u type=%u", m->ifm_msglen, m->ifm_version, m->ifm_type);
		if (m->ifm_type == RTM_IFINFO) {
			printf(" IFINFO addrs=0x%x flags=0x%x index=%u mtu=%u type=%u hdrlen=%u addrlen=%u baud=%u\n", m->ifm_addrs, m->ifm_flags, m->ifm_index, m->ifm_data.ifi_mtu, m->ifm_data.ifi_type, m->ifm_data.ifi_hdrlen, m->ifm_data.ifi_addrlen, m->ifm_data.ifi_baudrate);
			addrs(p + sizeof(*m), p + m->ifm_msglen, m->ifm_addrs);
		} else if (m->ifm_type == RTM_IFINFO2) {
			struct if_msghdr2 *m2 = (struct if_msghdr2 *)p;
			printf(" IFINFO2 addrs=0x%x flags=0x%x index=%u sndlen=%d maxlen=%d mtu=%u type=%u hdrlen=%u baud=%llu\n", m2->ifm_addrs, m2->ifm_flags, m2->ifm_index, m2->ifm_snd_len, m2->ifm_snd_maxlen, m2->ifm_data.ifi_mtu, m2->ifm_data.ifi_type, m2->ifm_data.ifi_hdrlen, (unsigned long long)m2->ifm_data.ifi_baudrate);
			addrs(p + sizeof(*m2), p + m2->ifm_msglen, m2->ifm_addrs);
		} else if (m->ifm_type == RTM_NEWADDR || m->ifm_type == RTM_DELADDR) {
			struct ifa_msghdr *a = (struct ifa_msghdr *)p;
			printf(" NEWADDR addrs=0x%x flags=0x%x index=%u metric=%d\n", a->ifam_addrs, a->ifam_flags, a->ifam_index, a->ifam_metric);
			addrs(p + sizeof(*a), p + a->ifam_msglen, a->ifam_addrs);
		} else if (m->ifm_type == RTM_NEWMADDR2) {
			struct ifma_msghdr2 *a = (struct ifma_msghdr2 *)p;
			printf(" NEWMADDR2 addrs=0x%x flags=0x%x index=%u refcount=%d\n", a->ifmam_addrs, a->ifmam_flags, a->ifmam_index, a->ifmam_refcount);
			addrs(p + sizeof(*a), p + a->ifmam_msglen, a->ifmam_addrs);
		} else {
			struct rt_msghdr *r = (struct rt_msghdr *)p;
			printf(" RT index=%u flags=0x%x addrs=0x%x pid=%d seq=%d err=%d use=%d inits=0x%x mtu=%u expire=%d", r->rtm_index, r->rtm_flags, r->rtm_addrs, r->rtm_pid, r->rtm_seq, r->rtm_errno, r->rtm_use, r->rtm_inits, r->rtm_rmx.rmx_mtu, (int)r->rtm_rmx.rmx_expire);
			if (m->ifm_type == RTM_GET2) {
				struct rt_msghdr2 *r2 = (struct rt_msghdr2 *)p;
				printf(" refcnt=%d parentflags=0x%x", r2->rtm_refcnt, r2->rtm_parentflags);
			}
			printf("\n");
			addrs(p + sizeof(*r), p + r->rtm_msglen, r->rtm_addrs);
		}
		if (m->ifm_msglen == 0)
			break;
		p += m->ifm_msglen;
	}
	return 0;
}
