/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The user tunnel of XNU (com.apple.net.utun_control) as WireGuard uses it: make utunN, give it an address, send a UDP datagram into it,
 * read the packet behind its address family, write the answer back, and see the interface go with the socket.  As root, the same source on a
 * Mac and on pearOS:  cc -O1 -o utun utun.c && sudo ./utun
 */
#include <sys/types.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <netinet/in.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int fails;
#define	CHECK(c, ...)	do { int c_ = (c), e_ = errno; if (!c_) { fails++; printf("FAIL "); } else printf("ok   "); printf(__VA_ARGS__); printf(" (errno %d)\n", e_); } while (0)

static uint16_t
cksum(const void *p, int n)
{
	const uint8_t *b = p;
	uint32_t s = 0;
	int i;

	for (i = 0; i + 1 < n; i += 2)
		s += (uint32_t)b[i] << 8 | b[i + 1];
	while (s >> 16)
		s = (s & 0xffff) + (s >> 16);
	return (htons((uint16_t)~s));
}

static int
utun_open(unsigned unit, char *name, socklen_t nlen)
{
	struct ctl_info ci;
	struct sockaddr_ctl sc;
	int fd;

	if ((fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)) < 0)
		return (-1);
	memset(&ci, 0, sizeof(ci));
	strcpy(ci.ctl_name, UTUN_CONTROL_NAME);
	if (ioctl(fd, CTLIOCGINFO, &ci) != 0)
		goto bad;
	memset(&sc, 0, sizeof(sc));
	sc.sc_len = sizeof(sc);
	sc.sc_family = AF_SYSTEM;
	sc.ss_sysaddr = AF_SYS_CONTROL;
	sc.sc_id = ci.ctl_id;
	sc.sc_unit = unit;
	if (connect(fd, (struct sockaddr *)&sc, sizeof(sc)) != 0)
		goto bad;
	if (name != NULL && getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &nlen) != 0)
		goto bad;
	return (fd);
bad:
	{
		int e = errno;

		close(fd);
		errno = e;
		return (-1);
	}
}

static void
sin_set(struct sockaddr *sa, const char *a)
{
	struct sockaddr_in *s = (struct sockaddr_in *)sa;

	memset(s, 0, sizeof(*s));
	s->sin_len = sizeof(*s);
	s->sin_family = AF_INET;
	inet_pton(AF_INET, a, &s->sin_addr);
}

/* one packet of the tunnel with IP version v, skipping others (IPv6 neighbour traffic and the like) */
static int
read_packet(int fd, uint8_t *b, int size, int af)
{
	struct pollfd p = { fd, POLLIN, 0 };
	int i, n;

	for (i = 0; i < 20; i++) {
		if (poll(&p, 1, 2000) != 1)
			return (-1);
		if ((n = (int)read(fd, b, size)) < 4)
			return (-1);
		if (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == af && (af != AF_INET || (n > 32 && b[4 + 9] == IPPROTO_UDP)))
			return (n);
	}
	return (-1);
}

int
main(void)
{
	char name[IFNAMSIZ] = { 0 }, n2[IFNAMSIZ] = { 0 };
	uint8_t b[2048], r[2048];
	struct ifaliasreq ifa;
	struct ifreq ifr;
	struct sockaddr_in to;
	struct kevent kev;
	struct timespec ts = { 2, 0 };
	int fd, fd2, s, n, kq, e;
	socklen_t len;
	ssize_t got;

	setvbuf(stdout, NULL, _IOLBF, 0);
	alarm(40);
	fd = utun_open(0, name, sizeof(name));
	CHECK(fd >= 0 && strncmp(name, "utun", 4) == 0, "a tunnel of the first free unit: %s", strncmp(name, "utun", 4) == 0 ? "utunN" : name);
	if (fd < 0)
		return (1);
	CHECK(if_nametoindex(name) != 0, "the interface exists");
	errno = 0;
	fd2 = utun_open((unsigned)atoi(name + 4) + 1, NULL, 0);
	CHECK(fd2 < 0 && errno == EBUSY, "the same unit again is EBUSY");
	fd2 = utun_open(41, n2, sizeof(n2));
	CHECK(fd2 >= 0 && strcmp(n2, "utun40") == 0, "unit 41 is utun40 (%s)", n2);
	close(fd2);
	CHECK(if_nametoindex("utun40") == 0, "closing removes the interface");

	s = socket(AF_INET, SOCK_DGRAM, 0);
	memset(&ifr, 0, sizeof(ifr));
	strcpy(ifr.ifr_name, name);
	CHECK(ioctl(s, SIOCGIFMTU, &ifr) == 0 && ifr.ifr_mtu == 1500, "MTU %d", ifr.ifr_mtu);
	memset(&ifa, 0, sizeof(ifa));
	strcpy(ifa.ifra_name, name);
	sin_set(&ifa.ifra_addr, "10.177.0.1");
	sin_set(&ifa.ifra_broadaddr, "10.177.0.2");
	sin_set(&ifa.ifra_mask, "255.255.255.255");
	CHECK(ioctl(s, SIOCAIFADDR, &ifa) == 0, "address 10.177.0.1 to 10.177.0.2");
	CHECK(ioctl(s, SIOCGIFFLAGS, &ifr) == 0 && (ifr.ifr_flags & IFF_POINTOPOINT) != 0, "point to point");
	usleep(200000);

	memset(&to, 0, sizeof(to));
	to.sin_len = sizeof(to);
	to.sin_family = AF_INET;
	to.sin_port = htons(4242);
	inet_pton(AF_INET, "10.177.0.2", &to.sin_addr);
	CHECK(sendto(s, "ping", 4, 0, (struct sockaddr *)&to, sizeof(to)) == 4, "send to the other end");
	kq = kqueue();
	EV_SET(&kev, fd, EVFILT_READ, EV_ADD, 0, 0, 0);
	kevent(kq, &kev, 1, NULL, 0, NULL);
	e = kevent(kq, NULL, 0, &kev, 1, &ts);
	CHECK(e == 1 && kev.ident == (uintptr_t)fd, "kqueue says there is a packet (%d)", e);
	n = read_packet(fd, b, sizeof(b), AF_INET);
	CHECK(n == 4 + 20 + 8 + 4 && (b[4] >> 4) == 4 && memcmp(b + n - 4, "ping", 4) == 0, "read: 4 bytes AF_INET and the IPv4 packet (%d bytes)", n);
	if (n > 32) {		/* the answer: addresses and ports swapped */
		uint8_t *ip = r + 4, *udp = ip + 20;

		memcpy(r, b, n);
		memcpy(ip + 12, b + 4 + 16, 4);
		memcpy(ip + 16, b + 4 + 12, 4);
		memcpy(udp, b + 4 + 22, 2);
		memcpy(udp + 2, b + 4 + 20, 2);
		udp[6] = udp[7] = 0;
		memcpy(udp + 8, "pong", 4);
		ip[10] = ip[11] = 0;
		*(uint16_t *)(ip + 10) = cksum(ip, 20);
		CHECK(write(fd, r, n) == n, "write the answer");
		{
			struct pollfd p = { s, POLLIN, 0 };
			struct sockaddr_in from;

			len = sizeof(from);
			got = poll(&p, 1, 2000) == 1 ? recvfrom(s, b, sizeof(b), 0, (struct sockaddr *)&from, &len) : -1;
			CHECK(got == 4 && memcmp(b, "pong", 4) == 0 && from.sin_port == htons(4242), "the socket gets it (%zd)", got);
		}
	}

	fcntl(fd, F_SETFL, O_NONBLOCK);
	while (read(fd, b, sizeof(b)) > 0)
		;
	CHECK(errno == EAGAIN, "a non-blocking read without a packet is EAGAIN");
	errno = 0;
	got = write(fd, "ab", 2);
	CHECK(got == 2, "a write shorter than the address family is accepted and dropped (%zd)", got);

	close(fd);
	usleep(200000);
	CHECK(if_nametoindex(name) == 0, "closing removes the interface");
	printf("%s: %d failure(s)\n", fails ? "FAILED" : "all passed", fails);
	return (fails != 0);
}
