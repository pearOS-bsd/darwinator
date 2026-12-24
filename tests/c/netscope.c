/*
 * netscope: interface-scoped routes (RTF_IFSCOPE, src/net_xnu_scope.c) and the path state of NECP (src/syscalls_necp.c), with raw Darwin system calls.  tests/run.sh makes the
 * pair epair9 with 10.99.0.1/24 on epair9a first.
 *   - RTM_ADD of a default route scoped to epair9a (XNU's rt_msghdr with RTF_IFSCOPE and rtm_index): answered with the flag; the unscoped lookup does not see it;
 *   - RTM_GET scoped to epair9a gives that route, the routing table dump shows it with RTF_IFSCOPE;
 *   - IP_BOUND_IF epair9a: a UDP socket takes its source address from the scoped route; getsockopt gives the interface back;
 *   - necp: a client bound to epair9a has a satisfied path on epair9a, the descriptor is readable until the result is copied, COPY_UPDATED_RESULT answers 0 then; deleting the scoped
 *     route makes the descriptor readable again (poll and kevent) and the path unsatisfied.
 * The exit status is the number of failures.
 */
#include "dsys.h"

#define	SYS_getsockname	32
#define	SYS_socket	97
#define	SYS_connect	98
#define	SYS_setsockopt	105
#define	SYS_getsockopt	118
#define	SYS_sysctl	202
#define	SYS_poll	230
#define	SYS_kqueue	362
#define	SYS_kevent	363
#define	SYS_necp_open	501
#define	SYS_necp_action	502

#define	RTF_GATEWAY	0x2
#define	RTF_HOST	0x4
#define	RTF_IFSCOPE	0x1000000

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
static int seq(const void *a, const void *b, int n) { const unsigned char *x = a, *y = b; while (n--) if (*x++ != *y++) return 0; return 1; }

static int bad;
static void check(const char *what, int ok)
{
	if (ok) { out("ok   "); out(what); out("\n"); }
	else { bad++; out("FAIL "); out(what); out("\n"); }
}

struct rtmsg { unsigned char hdr[92]; unsigned char sa[3][16]; };
struct sin { unsigned char len, fam; unsigned short port; unsigned char a[4]; unsigned char zero[8]; };

static const unsigned char gw[4] = { 10, 99, 0, 2 }, me[4] = { 10, 99, 0, 1 }, far[4] = { 192, 0, 2, 1 };
static char big[1 << 16];

static void mksin(void *p, const unsigned char *a)
{
	struct sin *s = p;
	mset(s, 0, sizeof(*s));
	s->len = 16; s->fam = 2;
	if (a) mcpy(s->a, a, 4);
}

/* one routing message of XNU's layout; naddr 1: destination, 3: destination, gateway, mask.  The reply with our sequence number comes into r.  Returns the errno of the write */
static int rt(int s, int type, int flags, int index, const unsigned char *dst, const unsigned char *gwa, int naddr, int seqno, struct rtmsg *r)
{
	struct rtmsg m;
	static char rb[2048];
	int len = 92 + 16 * naddr, i, err = 0;
	i64 n;

	mset(&m, 0, sizeof(m));
	*(unsigned short *)m.hdr = len;
	m.hdr[2] = 5; m.hdr[3] = type;
	*(unsigned short *)(m.hdr + 4) = index;
	*(int *)(m.hdr + 8) = flags;
	*(int *)(m.hdr + 12) = naddr == 3 ? 7 : 1;
	*(int *)(m.hdr + 20) = seqno;
	mksin(m.sa[0], dst);
	if (naddr == 3) { mksin(m.sa[1], gwa); mksin(m.sa[2], 0); }
	n = dsys(SYS_write, s, (i64)&m, len, 0, 0, 0);
	if (n < 0) err = (int)-n;
	mset(r, 0, sizeof(*r));
	for (i = 0; i < 40; i++) {
		struct { int fd; short ev, rev; } p = { s, 1, 0 };
		if (dsys(SYS_poll, (i64)&p, 1, 1000, 0, 0, 0) <= 0) break;
		n = dsys(SYS_read, s, (i64)rb, sizeof(rb), 0, 0, 0);
		if (n < 92) break;
		if (rb[3] == type && *(int *)(rb + 20) == seqno) { mcpy(r, rb, n < (i64)sizeof(*r) ? (u64)n : sizeof(*r)); break; }
	}
	return err;
}

static int rt_flags(const struct rtmsg *r) { return *(const int *)(r->hdr + 8); }
static int rt_index(const struct rtmsg *r) { return *(const unsigned short *)(r->hdr + 4); }

static int tlv(unsigned char *b, int off, int type, const void *v, unsigned len)
{
	b[off] = type;
	mcpy(b + off + 1, &len, 4);
	mcpy(b + off + 5, v, len);
	return off + 5 + len;
}
static const unsigned char *tlv_find(const unsigned char *b, int blen, int type)
{
	int off = 0;
	while (off + 5 <= blen) {
		unsigned l;
		mcpy(&l, b + off + 1, 4);
		if (b[off] == type) return b + off + 5;
		off += 5 + l;
	}
	return 0;
}
static int readable(int fd, int ms)
{
	struct { int fd; short ev, rev; } p = { fd, 1, 0 };
	return dsys(SYS_poll, (i64)&p, 1, ms, 0, 0, 0) == 1 && (p.rev & 1);
}

void cmain(void)
{
	int idx = 0, s = (int)dsys(SYS_socket, 17, 3, 0, 0, 0, 0);
	struct rtmsg r;

	/* the index of epair9a from NET_RT_IFLIST */
	{
		int mib[6] = { 4, 17, 0, 0, 3, 0 };
		u64 len = sizeof(big);
		if (dsys(SYS_sysctl, (i64)mib, 6, (i64)big, (i64)&len, 0, 0) == 0)
			for (u64 p = 0; p + 20 <= len;) {
				unsigned short ml = *(unsigned short *)(big + p);
				if (ml == 0 || p + ml > len) break;
				if (big[p + 3] == 14 && big[p + 112 + 5] == 7 && seq(big + p + 112 + 8, "epair9a", 7))
					idx = *(unsigned short *)(big + p + 12);
				p += ml;
			}
	}
	check("epair9a is there", idx != 0);

	check("RTM_ADD default, scoped to epair9a, is answered with RTF_IFSCOPE",
	    rt(s, 1, 1 | RTF_GATEWAY | RTF_IFSCOPE, idx, 0, gw, 3, 100, &r) == 0 && r.hdr[3] == 1 && (rt_flags(&r) & RTF_IFSCOPE) && rt_index(&r) == idx);
	check("adding it again answers EEXIST", rt(s, 1, 1 | RTF_GATEWAY | RTF_IFSCOPE, idx, 0, gw, 3, 105, &r) == 17);
	(void)rt(s, 4, 1, 0, far, 0, 1, 101, &r);
	check("the unscoped RTM_GET does not see the scoped route", rt_index(&r) != idx);
	check("RTM_GET scoped to epair9a gives the scoped default with its gateway",
	    rt(s, 4, 1 | RTF_IFSCOPE, idx, far, 0, 1, 102, &r) == 0 && rt_index(&r) == idx && (rt_flags(&r) & (RTF_IFSCOPE | RTF_GATEWAY)) == (RTF_IFSCOPE | RTF_GATEWAY) && seq(r.sa[1] + 4, gw, 4));
	{
		int mib[6] = { 4, 17, 0, 2, 1, 0 };
		u64 len = sizeof(big);
		int scoped = 0;
		if (dsys(SYS_sysctl, (i64)mib, 6, (i64)big, (i64)&len, 0, 0) == 0)
			for (u64 p = 0; p + 92 <= len;) {
				unsigned short ml = *(unsigned short *)(big + p);
				int f = *(int *)(big + p + 8);
				if (ml < 92 || p + ml > len) break;
				if ((f & RTF_IFSCOPE) && (f & RTF_GATEWAY) && *(unsigned short *)(big + p + 4) == idx) scoped++;
				p += ml;
			}
		check("NET_RT_DUMP lists the scoped default once, with RTF_IFSCOPE", scoped == 1);
	}

	{
		int u = (int)dsys(SYS_socket, 2, 2, 0, 0, 0, 0), got = 0;
		unsigned glen = 4;
		struct sin to, from;
		unsigned alen = sizeof(from);

		check("setsockopt IP_BOUND_IF epair9a", dsys(SYS_setsockopt, u, 0, 25, (i64)&idx, 4, 0) == 0);
		check("getsockopt IP_BOUND_IF gives epair9a", dsys(SYS_getsockopt, u, 0, 25, (i64)&got, (i64)&glen, 0) == 0 && got == idx);
		mksin(&to, far); to.port = 0x3500;
		mset(&from, 0, sizeof(from));
		check("a bound socket connects through the scoped route: source 10.99.0.1",
		    dsys(SYS_connect, u, (i64)&to, sizeof(to), 0, 0, 0) == 0 && dsys(SYS_getsockname, u, (i64)&from, (i64)&alen, 0, 0, 0) == 0 && seq(from.a, me, 4));
		dsys(SYS_close, u, 0, 0, 0, 0, 0);
	}

	{
		int n = (int)dsys(SYS_necp_open, 0, 0, 0, 0, 0, 0), kq = (int)dsys(SYS_kqueue, 0, 0, 0, 0, 0, 0);
		unsigned char params[128], id[16], res[1024];
		struct sin to;
		struct { u64 ident; short filter; unsigned short flags; unsigned fflags; i64 data; u64 udata; } kev, ev;
		struct { i64 sec, nsec; } ts = { 3, 0 }, zero = { 0, 0 };
		int plen, len, flags = 0;
		const unsigned char *v;

		mksin(&to, far);
		{
			unsigned char ra[29];

			mset(ra, 0, sizeof(ra));
			ra[0] = 32;			/* struct necp_policy_condition_addr: prefix, sockaddr union */
			mcpy(ra + 1, &to, sizeof(to));
			plen = tlv(params, 0, 13, ra, sizeof(ra));
		}
		plen = tlv(params, plen, 9, "epair9a", 8);
		mset(&kev, 0, sizeof(kev));
		kev.ident = n; kev.filter = -1; kev.flags = 1 | 0x20;	/* EVFILT_READ, EV_ADD | EV_CLEAR */
		check("necp_open + kevent EVFILT_READ on it", n >= 0 && dsys(SYS_kevent, kq, (i64)&kev, 1, 0, 0, (i64)&zero) == 0);
		check("necp ADD", dsys(SYS_necp_action, n, 1, (i64)id, 16, (i64)params, plen) == 0);
		check("a new client: the descriptor is readable", readable(n, 0) && dsys(SYS_kevent, kq, 0, 0, (i64)&ev, 1, (i64)&ts) == 1);
		len = (int)dsys(SYS_necp_action, n, 4, (i64)id, 16, (i64)res, sizeof(res));
		if (len > 0 && (v = tlv_find(res, len, 7)) != 0) mcpy(&flags, v, 4);
		check("the path to 192.0.2.1 bound to epair9a is satisfied", (flags & 0x20) != 0);
		v = len > 0 ? tlv_find(res, len, 8) : 0;
		check("its interface is epair9a", v != 0 && *(const unsigned *)(v + 4) == (unsigned)idx);
		check("read: the descriptor is not readable any more", !readable(n, 0));
		check("COPY_UPDATED_RESULT with nothing new answers 0", dsys(SYS_necp_action, n, 16, (i64)id, 16, (i64)res, sizeof(res)) == 0);

		check("RTM_DELETE of the scoped default", rt(s, 2, 1 | RTF_GATEWAY | RTF_IFSCOPE, idx, 0, gw, 3, 103, &r) == 0 && r.hdr[3] == 2 && (rt_flags(&r) & RTF_IFSCOPE));
		check("the route is gone: kevent and poll say readable", dsys(SYS_kevent, kq, 0, 0, (i64)&ev, 1, (i64)&ts) == 1 && readable(n, 3000));
		len = (int)dsys(SYS_necp_action, n, 16, (i64)id, 16, (i64)res, sizeof(res));
		flags = -1;
		if (len > 0 && (v = tlv_find(res, len, 7)) != 0) mcpy(&flags, v, 4);
		check("the updated path is not satisfied", flags >= 0 && (flags & 0x20) == 0);
		check("necp REMOVE", dsys(SYS_necp_action, n, 2, (i64)id, 16, 0, 0) == 0);
		check("RTM_GET scoped after the delete fails (ESRCH)", rt(s, 4, 1 | RTF_IFSCOPE, idx, far, 0, 1, 104, &r) == 3);
		dsys(SYS_close, n, 0, 0, 0, 0, 0);
		dsys(SYS_close, kq, 0, 0, 0, 0, 0);
	}
	out("netscope: "); num(bad); out(" failure(s)\n");
	dsys(SYS_exit, bad, 0, 0, 0, 0, 0);
}

#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n\tud2\n");
#else
__asm__(".globl _start\n_start:\n\tbl cmain\n\tbrk #0\n");
#endif
