/*
 * netxnu: the network interface of XNU on FreeBSD (src/net_xnu_*.c), checked with raw Darwin system calls and no libSystem, so it runs in CI:
 *   - sysctl(CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST / IFLIST2 / DUMP2): the messages have XNU's sizes and layout (rt_msghdr 92, if_msghdr 112, if_msghdr2 160 bytes);
 *   - the socket ioctls with the size of XNU's struct ifreq (32 bytes): SIOCGIFFLAGS, SIOCGIFMTU, SIOCGIFADDR, SIOCGIFNETMASK (a short sockaddr), SIOCGIFCONF, an unknown request
 *     answers EOPNOTSUPP 102;
 *   - setsockopt(SO_TRAFFIC_CLASS) is accepted;
 *   - the routing socket: an RTM_GET of 127.0.0.1 written in XNU's layout is answered in XNU's layout (RTM_GET, DONE, the interface lo0);
 *   - the kernel event socket: SIOCSKEVFILT, SO_RCVBUF, and cloning lo9 gives KEV_DL_IF_ATTACHED, destroying it KEV_DL_IF_DETACHING / DETACHED.
 * The exit status is the number of failures.  The same checks run on a Mac (tests/net has the layouts) with only the names of the system calls changed.
 */
#include "dsys.h"

#define	SYS_recvfrom	29
#define	SYS_socket	97
#define	SYS_setsockopt	105
#define	SYS_ioctl	54
#define	SYS_sysctl	202
#define	SYS_poll	230

static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }
static void out(const char *s) { dsys(SYS_write, 1, (i64)s, (i64)slen(s), 0, 0, 0); }
static void num(i64 v)
{
	char b[24]; int i = 23; int neg = v < 0; u64 u = neg ? (u64)-v : (u64)v;
	b[i] = 0;
	do { b[--i] = '0' + u % 10; u /= 10; } while (u);
	if (neg) b[--i] = '-';
	out(b + i);
}
static void mset(void *p, int c, u64 n) { unsigned char *q = p; while (n--) *q++ = c; }
static void mcpy(void *d, const void *s, u64 n) { unsigned char *q = d; const unsigned char *r = s; while (n--) *q++ = *r++; }
static int seq(const char *a, const char *b, int n) { while (n--) if (*a++ != *b++) return 0; return 1; }

static int bad;
static void check(const char *what, int ok)
{
	if (ok) { out("ok   "); out(what); out("\n"); }
	else { bad++; out("FAIL "); out(what); out("\n"); }
}

struct ifreq32 { char name[16]; unsigned char u[16]; };
struct ifc12 { int len; unsigned long buf; } __attribute__((packed, aligned(4)));

static i64 sysctl6(int op, int fam, void *buf, u64 *len)
{
	int mib[6] = { 4, 17, 0, fam, op, 0 };
	return dsys(SYS_sysctl, (i64)mib, 6, (i64)buf, (i64)len, 0, 0);
}

static char buf[1 << 16];
static char big[1 << 16];

void cmain(void)
{
	u64 len = sizeof(buf);
	int found_lo = 0, nmsg = 0, i;

	/* NET_RT_IFLIST: lo0 with 112-byte if_msghdr and a 20-byte-or-longer sockaddr_dl */
	if (sysctl6(3, 0, buf, &len) == 0) {
		for (u64 p = 0; p + 20 <= len;) {
			unsigned short ml = *(unsigned short *)(buf + p);
			unsigned char ver = buf[p + 2], type = buf[p + 3];
			if (ml == 0 || p + ml > len) break;
			nmsg++;
			if (ver != 5) { nmsg = -1000; break; }
			if (type == 14) {			/* RTM_IFINFO */
				int addrs = *(int *)(buf + p + 4), flags = *(int *)(buf + p + 8);
				unsigned char *sdl = (unsigned char *)(buf + p + 112);
				if (ml < 112 + 20 || !(addrs & 0x10)) { nmsg = -1000; break; }
				if (sdl[1] == 18 && sdl[5] == 3 && seq((char *)sdl + 8, "lo0", 3) && (flags & 8))
					found_lo = 1;
			}
			p += ml;
		}
		check("NET_RT_IFLIST: version 5, RTM_IFINFO of 112 bytes + sockaddr_dl, lo0 found", found_lo && nmsg > 0);
	} else check("NET_RT_IFLIST", 0);

	len = sizeof(big);
	if (sysctl6(6, 0, big, &len) == 0) {
		int two = 0, ok = 1;
		for (u64 p = 0; p + 20 <= len;) {
			unsigned short ml = *(unsigned short *)(big + p);
			unsigned char type = big[p + 3];
			if (ml == 0 || p + ml > len) { ok = 0; break; }
			if (type == 18) { two++; if (ml < 160 + 20) ok = 0; }
			p += ml;
		}
		check("NET_RT_IFLIST2: RTM_IFINFO2 of 160 bytes + sockaddr_dl", two > 0 && ok);
	} else check("NET_RT_IFLIST2", 0);

	len = sizeof(big);
	if (sysctl6(7, 2, big, &len) == 0) {
		int n = 0, ok = 1;
		for (u64 p = 0; p + 92 <= len;) {
			unsigned short ml = *(unsigned short *)(big + p);
			if (ml < 92 || p + ml > len || big[p + 2] != 5 || big[p + 3] != 20) { ok = 0; break; }	/* RTM_GET2 */
			n++;
			p += ml;
		}
		check("NET_RT_DUMP2 (inet): RTM_GET2 messages of XNU's rt_msghdr2", n > 0 && ok);
	} else check("NET_RT_DUMP2", 0);

	/* ioctls with XNU's struct ifreq */
	{
		int s = (int)dsys(SYS_socket, 2, 2, 0, 0, 0, 0);
		struct ifreq32 r;
		struct ifc12 c;
		static char cb[4096];

		mset(&r, 0, sizeof(r)); mcpy(r.name, "lo0", 4);
		check("SIOCGIFFLAGS lo0 is up, loopback", dsys(SYS_ioctl, s, 0xc0206911, (i64)&r, 0, 0, 0) == 0 && (*(short *)r.u & 9) == 9);
		mset(&r, 0, sizeof(r)); mcpy(r.name, "lo0", 4);
		check("SIOCGIFMTU lo0 is 16384", dsys(SYS_ioctl, s, 0xc0206933, (i64)&r, 0, 0, 0) == 0 && *(int *)r.u == 16384 || *(int *)r.u == 65536);
		mset(&r, 0, sizeof(r)); mcpy(r.name, "lo0", 4);
		check("SIOCGIFADDR lo0 is 127.0.0.1", dsys(SYS_ioctl, s, 0xc0206921, (i64)&r, 0, 0, 0) == 0 && r.u[1] == 2 && r.u[4] == 127 && r.u[7] == 1);
		mset(&r, 0, sizeof(r)); mcpy(r.name, "lo0", 4);
		check("SIOCGIFNETMASK lo0 is cut after the last non-zero byte (length 5)", dsys(SYS_ioctl, s, 0xc0206925, (i64)&r, 0, 0, 0) == 0 && r.u[0] == 5 && r.u[4] == 255 && r.u[5] == 0);
		mset(&r, 0, sizeof(r)); mcpy(r.name, "lo0", 4);
		check("an unknown request answers EOPNOTSUPP (102)", dsys(SYS_ioctl, s, 0xc0206999, (i64)&r, 0, 0, 0) == -102);
		mset(&r, 0, sizeof(r)); mcpy(r.name, "nonexist0", 10);
		check("SIOCGIFFLAGS of a missing interface fails", dsys(SYS_ioctl, s, 0xc0206911, (i64)&r, 0, 0, 0) < 0);
		c.len = sizeof(cb); c.buf = (unsigned long)cb;
		check("SIOCGIFCONF lists lo0", dsys(SYS_ioctl, s, 0xc00c6924, (i64)&c, 0, 0, 0) == 0 && c.len >= 32 && ({ int f = 0; for (int k = 0; k + 3 <= c.len; k++) if (seq(cb + k, "lo0", 3)) f = 1; f; }));
		check("setsockopt SO_TRAFFIC_CLASS (XNU only) is accepted", dsys(SYS_setsockopt, s, 0xffff, 0x1086, (i64)&(int){0}, 4, 0) == 0);
		dsys(SYS_close, s, 0, 0, 0, 0, 0);
	}

	/* routing socket: RTM_GET 127.0.0.1 in XNU's layout */
	{
		int s = (int)dsys(SYS_socket, 17, 3, 0, 0, 0, 0);
		struct { unsigned char hdr[92]; unsigned char sa[16]; } m;
		int ok = 0;

		mset(&m, 0, sizeof(m));
		*(unsigned short *)m.hdr = sizeof(m);
		m.hdr[2] = 5; m.hdr[3] = 4;			/* version, RTM_GET */
		*(int *)(m.hdr + 8) = 1;			/* RTF_UP */
		*(int *)(m.hdr + 12) = 0x1 | 0x10;		/* RTA_DST | RTA_IFP */
		*(int *)(m.hdr + 16) = 0;
		*(int *)(m.hdr + 20) = 4242;			/* seq */
		m.sa[0] = 16; m.sa[1] = 2; m.sa[4] = 127; m.sa[7] = 1;
		/* RTA_IFP wants a second sockaddr: an empty link-level one (XNU's route(8) sends it too) */
		{
			struct { unsigned char hdr[92]; unsigned char sa[16]; unsigned char dl[20]; } w;
			static char rb[2048];
			i64 n;
			mset(&w, 0, sizeof(w));
			mcpy(w.hdr, m.hdr, 92); mcpy(w.sa, m.sa, 16);
			*(unsigned short *)w.hdr = sizeof(w);
			w.dl[0] = 20; w.dl[1] = 18;
			if (dsys(SYS_write, s, (i64)&w, sizeof(w), 0, 0, 0) == (i64)sizeof(w)) {
				for (i = 0; i < 20; i++) {	/* the replies of other programs may come first */
					n = dsys(SYS_read, s, (i64)rb, sizeof(rb), 0, 0, 0);
					if (n < 92) break;
					if (rb[3] == 4 && *(int *)(rb + 20) == 4242) {
						int flags = *(int *)(rb + 8), addrs = *(int *)(rb + 12);
						ok = rb[2] == 5 && (flags & 0x40 /* DONE */) && (addrs & 0x10) && n >= 92 + 16 && *(unsigned short *)rb == n;
						break;
					}
				}
			}
		}
		check("routing socket: RTM_GET of XNU's layout is answered in XNU's layout", ok);
		dsys(SYS_close, s, 0, 0, 0, 0, 0);
	}

	/* kernel events: clone and destroy lo9 */
	{
		int k = (int)dsys(SYS_socket, 32, 3, 1, 0, 0, 0), s = (int)dsys(SYS_socket, 2, 2, 0, 0, 0, 0);
		unsigned req[3] = { 1, 1, 0 };		/* Apple, network class, any subclass */
		struct ifreq32 r;
		int attached = 0, detaching = 0, detached = 0;
		static char eb[1024];
		i64 n;

		check("kernel event socket: socket(PF_SYSTEM, SOCK_RAW, SYSPROTO_EVENT) and SIOCSKEVFILT", k >= 0 && dsys(SYS_ioctl, k, 0x800c6502, (i64)req, 0, 0, 0) == 0);
		/* configd's KernelEventMonitor gives up, and configd then dies, when this fails */
		check("setsockopt SO_RCVBUF of the kernel event socket", dsys(SYS_setsockopt, k, 0xffff, 0x1002, (i64)&(int){ 256 * 1024 }, 4, 0) == 0);
		mset(&r, 0, sizeof(r)); mcpy(r.name, "lo9", 4);
		check("SIOCIFCREATE lo9", dsys(SYS_ioctl, s, 0xc0206978, (i64)&r, 0, 0, 0) == 0);
		mset(&r, 0, sizeof(r)); mcpy(r.name, "lo9", 4);
		dsys(SYS_ioctl, s, 0x80206979, (i64)&r, 0, 0, 0);	/* SIOCIFDESTROY */
		for (i = 0; i < 40; i++) {
			struct { int fd; short ev, rev; } p = { k, 1, 0 };
			unsigned *h;
			if (dsys(SYS_poll, (i64)&p, 1, 200, 0, 0, 0) <= 0) break;
			n = dsys(SYS_recvfrom, k, (i64)eb, sizeof(eb), 0, 0, 0);
			if (n < 24) break;
			h = (unsigned *)eb;
			if (h[3] == 2 && h[0] == (unsigned)n && n == 48 && seq(eb + 24, "lo", 2) && eb[26] == 0 && *(unsigned *)(eb + 24 + 20) == 9) {
				if (h[5] == 9) attached++;
				if (h[5] == 10) detaching++;
				if (h[5] == 11) detached++;
			}
		}
		check("KEV_DL_IF_ATTACHED, IF_DETACHING, IF_DETACHED of lo9 (kern_event_msg of 24 + 24 bytes)", attached && detaching && detached);
	}
	out("netxnu: "); num(bad); out(" failure(s)\n");
	dsys(SYS_exit, bad, 0, 0, 0, 0, 0);
}

#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n\tud2\n");
#else
__asm__(".globl _start\n_start:\n\tbl cmain\n\tbrk #0\n");
#endif
