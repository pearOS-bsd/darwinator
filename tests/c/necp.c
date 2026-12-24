/*
 * necp: NECP policy sessions (src/syscalls_necp_policy.c), network agents (src/net_xnu_agent.c), COPY_INTERFACE and the scoped link-local route, with raw Darwin
 * system calls.  tests/run.sh makes the pair epair9 with 10.99.0.1/24 on epair9a first.  The exit status is the number of failures.
 */
#include "dsys.h"

#define	SYS_ioctl	54
#define	SYS_socket	97
#define	SYS_connect	98
#define	SYS_setsockopt	105
#define	SYS_sysctl	202
#define	SYS_necp_match_policy 460
#define	SYS_necp_open	501
#define	SYS_necp_action	502
#define	SYS_necp_session_open	522
#define	SYS_necp_session_action	523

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

struct sin { unsigned char len, fam; unsigned short port; unsigned char a[4]; unsigned char zero[8]; };
static const unsigned char peer[4] = { 10, 99, 0, 2 }, me[4] = { 10, 99, 0, 1 };
static char big[1 << 16];

static void mksin(struct sin *s, const unsigned char *a)
{
	mset(s, 0, sizeof(*s));
	s->len = 16; s->fam = 2;
	mcpy(s->a, a, 4);
}
/* struct necp_policy_condition_addr: prefix, sockaddr union (29 bytes) */
static void mkaddr(unsigned char *ra, const unsigned char *a)
{
	struct sin s;
	mset(ra, 0, 29);
	ra[0] = 32;
	mksin(&s, a);
	mcpy(ra + 1, &s, sizeof(s));
}
static i64 action(int s, int a, const void *in, u64 inlen, void *o, u64 olen) { return dsys(SYS_necp_session_action, s, a, (i64)in, (i64)inlen, (i64)o, (i64)olen); }

/* one policy: order 10, a result, one condition on the remote address */
static i64 policy(int s, const unsigned char *result, int rlen, const unsigned char *remote)
{
	unsigned char p[128], cond[31];
	unsigned order = 10, id = 0;
	int n;
	i64 r;

	cond[0] = 13; cond[1] = 0;
	mkaddr(cond + 2, remote);
	n = tlv(p, 0, 2, &order, 4);
	n = tlv(p, n, 4, result, rlen);
	n = tlv(p, n, 3, cond, sizeof(cond));
	r = action(s, 1, p, n, &id, 4);
	return r != 0 ? r : (i64)id;
}

/* a policy whose condition is this process (XNU refuses address conditions for the socket-only results) */
static i64 policy_pid(int s, const unsigned char *result, int rlen)
{
	unsigned char p[128], cond[6];
	unsigned order = 10, id = 0, pid = (unsigned)dsys(SYS_getpid, 0, 0, 0, 0, 0, 0);
	int n;
	i64 r;

	cond[0] = 6; cond[1] = 0;
	mcpy(cond + 2, &pid, 4);
	n = tlv(p, 0, 2, &order, 4);
	n = tlv(p, n, 4, result, rlen);
	n = tlv(p, n, 3, cond, sizeof(cond));
	r = action(s, 1, p, n, &id, 4);
	return r != 0 ? r : (i64)id;
}

/* necp_match_policy for a remote address: the aggregate result */
static int match(const unsigned char *remote, unsigned *agg)
{
	unsigned char p[64], ra[29];
	int n;

	mkaddr(ra, remote);
	n = tlv(p, 0, 13, ra, sizeof(ra));
	mset(agg, 0, 688);
	return (int)dsys(SYS_necp_match_policy, (i64)p, n, (i64)agg, 0, 0, 0);
}

static i64 udp_connect(const unsigned char *to)
{
	int u = (int)dsys(SYS_socket, 2, 2, 0, 0, 0, 0);
	struct sin s;
	i64 r;

	mksin(&s, to); s.port = 0x3500;
	r = dsys(SYS_connect, u, (i64)&s, sizeof(s), 0, 0, 0);
	dsys(SYS_close, u, 0, 0, 0, 0, 0);
	return r;
}

static int ifindex(void)
{
	int mib[6] = { 4, 17, 0, 0, 3, 0 };
	u64 len = sizeof(big);
	if (dsys(SYS_sysctl, (i64)mib, 6, (i64)big, (i64)&len, 0, 0) == 0)
		for (u64 p = 0; p + 20 <= len;) {
			unsigned short ml = *(unsigned short *)(big + p);
			if (ml == 0 || p + ml > len) break;
			if (big[p + 3] == 14 && big[p + 112 + 5] == 7 && seq(big + p + 112 + 8, "epair9a", 7))
				return *(unsigned short *)(big + p + 12);
			p += ml;
		}
	return 0;
}

void cmain(void)
{
	static unsigned agg[172];
	static unsigned char res[1024], buf[512];
	const unsigned char drop[1] = { 3 };
	unsigned char scoped[9] = { 12, 'e', 'p', 'a', 'i', 'r', '9', 'a', 0 };
	int idx = ifindex(), s, n = (int)dsys(SYS_necp_open, 0, 0, 0, 0, 0, 0);
	i64 id;

	check("epair9a is there", idx != 0);

	/* copy interface: struct necp_interface_details */
	{
		check("COPY_INTERFACE answers 0", dsys(SYS_necp_action, n, 9, (i64)&idx, 4, (i64)buf, 116) == 0);
		check("its name and index", seq(buf, "epair9a", 8) && *(int *)(buf + 24) == idx);
		check("its netmask", buf[92] == 255 && buf[93] == 255 && buf[94] == 255 && buf[95] == 0);
		check("an unknown action is EINVAL", dsys(SYS_necp_action, n, 99, 0, 0, 0, 0) == -22);
	}

	/* a policy session */
	s = (int)dsys(SYS_necp_session_open, 0, 0, 0, 0, 0, 0);
	check("necp_session_open as root", s >= 0);
	check("an empty policy is EINVAL", action(s, 1, buf, 0, &id, 4) == -22);
	check("a session action on a client descriptor is EINVAL", action(n, 4, 0, 0, 0, 0) == -22);
	id = policy(s, drop, 1, peer);
	check("POLICY_ADD drop 10.99.0.2", id > 0);
	check("not applied yet: connect works", udp_connect(peer) == 0);
	check("APPLY_ALL", action(s, 4, 0, 0, 0, 0) == 0);
	check("necp_match_policy says drop", match(peer, agg) == 0 && agg[0] == 3 && agg[5] == (unsigned)id);
	check("another address is not dropped", match(me, agg) == 0 && agg[0] != 3);
	check("connect to it answers EHOSTUNREACH", udp_connect(peer) == -65);
	{
		unsigned pid = (unsigned)id, got;
		check("POLICY_GET gives order, result, condition", action(s, 2, &pid, 4, buf, sizeof(buf)) == 0 && buf[0] == 2 && *(unsigned *)(buf + 5) == 10);
		check("LIST_ALL gives its id", action(s, 5, 0, 0, buf, sizeof(buf)) == 0 && buf[0] == 5 && (mcpy(&got, buf + 5, 4), got == pid));
		check("POLICY_DELETE + APPLY_ALL", action(s, 3, &pid, 4, 0, 0) == 0 && action(s, 4, 0, 0, 0, 0) == 0);
		check("deleted: GET answers ENOENT, connect works", action(s, 2, &pid, 4, buf, sizeof(buf)) == -2 && udp_connect(peer) == 0);
	}
	check("an address condition with SOCKET_SCOPED is EINVAL", policy(s, scoped, sizeof(scoped), peer) == -22);
	id = policy_pid(s, scoped, sizeof(scoped));
	check("a SOCKET_SCOPED policy matches with the interface", id > 0 && action(s, 4, 0, 0, 0, 0) == 0 && match(peer, agg) == 0 && agg[0] == 12 && agg[1] == (unsigned)idx);
	dsys(SYS_close, s, 0, 0, 0, 0, 0);
	check("closing the session removes its policies", match(peer, agg) == 0 && agg[0] != 12);

	/* loopback passes */
	{
		static const unsigned char lo[4] = { 127, 0, 0, 1 };
		check("a loopback destination: PASS", match(lo, agg) == 0 && agg[0] == 1 && agg[4] != 0);
	}

	/* a network agent */
	{
		int a = (int)dsys(SYS_socket, 32, 2, 2, 0, 0, 0), got, len, flags = 0;
		static const char name[] = "com.apple.net.netagent";
		struct { unsigned id; char name[96]; } info;
		struct { unsigned char len, fam; unsigned short sys; unsigned id, unit, res[5]; } addr;
		static unsigned char agent[216], msg[64], id2[16], params[64];
		static const unsigned char uuid[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
		struct { char name[16]; unsigned char uuid[16]; } ifa;
		struct { char name[16]; unsigned count, pad; u64 ids; } list;
		const unsigned char *v;
		int plen;

		mset(&info, 0, sizeof(info));
		mcpy(info.name, name, sizeof(name));
		check("socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)", a >= 0);
		check("CTLIOCGINFO com.apple.net.netagent", dsys(SYS_ioctl, a, 0xc0644e03, (i64)&info, 0, 0, 0) == 0 && info.id != 0);
		mset(&addr, 0, sizeof(addr));
		addr.len = 32; addr.fam = 32; addr.sys = 2; addr.id = info.id;
		check("connect to the control", dsys(SYS_connect, a, (i64)&addr, sizeof(addr), 0, 0, 0) == 0);
		mcpy(agent, uuid, 16);
		mcpy(agent + 16, "pearos.test", 12);
		mcpy(agent + 48, "test", 5);
		check("setsockopt REGISTER", dsys(SYS_setsockopt, a, 2, 1, (i64)agent, sizeof(agent), 0) == 0);
		check("a second register on the socket is EINVAL", dsys(SYS_setsockopt, a, 2, 1, (i64)agent, sizeof(agent), 0) == -22);
		check("COPY_AGENT gives it", dsys(SYS_necp_action, n, 8, (i64)uuid, 16, (i64)buf, sizeof(buf)) == 0 && seq(buf, uuid, 16) && seq(buf + 16, "pearos.test", 12) && (buf[208] & 1));

		plen = tlv(params, 0, 112, uuid, 16);
		check("necp ADD requiring the agent (no policy gives it)", dsys(SYS_necp_action, n, 1, (i64)id2, 16, (i64)params, plen) == 0);
		len = (int)dsys(SYS_necp_action, n, 4, (i64)id2, 16, (i64)res, sizeof(res));
		if (len > 0 && (v = tlv_find(res, len, 7)) != 0) mcpy(&flags, v, 4);
		check("the path is not satisfied", len > 0 && (flags & 0x20) == 0);
		plen = tlv(params, 0, 130, uuid, 16);
		check("necp AGENT: trigger", dsys(SYS_necp_action, n, 7, (i64)id2, 16, (i64)params, plen) == 0);
		got = (int)dsys(SYS_read, a, (i64)msg, sizeof(msg), 0, 0, 0);
		check("the agent gets CLIENT_TRIGGER with the client's id", got == 32 && msg[0] == 13 && seq(msg + 16, id2, 16));

		mset(&ifa, 0, sizeof(ifa));
		mcpy(ifa.name, "epair9a", 8);
		mcpy(ifa.uuid, uuid, 16);
		check("SIOCAIFAGENTID epair9a", dsys(SYS_ioctl, (int)dsys(SYS_socket, 2, 2, 0, 0, 0, 0), 0x802069a5, (i64)&ifa, 0, 0, 0) == 0);
		mset(&list, 0, sizeof(list));
		mcpy(list.name, "epair9a", 8);
		list.count = 4; list.ids = (u64)buf;
		check("SIOCGIFAGENTIDS lists it", dsys(SYS_ioctl, (int)dsys(SYS_socket, 2, 2, 0, 0, 0, 0), 0xc02069a7, (i64)&list, 0, 0, 0) == 0 && list.count == 1 && seq(buf, uuid, 16));
		check("setsockopt UNREGISTER", dsys(SYS_setsockopt, a, 2, 2, 0, 0, 0) == 0);
		check("COPY_AGENT after it answers ENOENT", dsys(SYS_necp_action, n, 8, (i64)uuid, 16, (i64)buf, sizeof(buf)) == -2);
		check("SIOCDIFAGENTID", dsys(SYS_ioctl, (int)dsys(SYS_socket, 2, 2, 0, 0, 0, 0), 0x802069a6, (i64)&ifa, 0, 0, 0) == 0);
		dsys(SYS_close, a, 0, 0, 0, 0, 0);
	}

	/* netstat -rn: the link-local prefix of an interface is scoped */
	{
		int mib[6] = { 4, 17, 0, 30, 1, 0 };
		u64 len = sizeof(big);
		int scopedll = 0;
		if (dsys(SYS_sysctl, (i64)mib, 6, (i64)big, (i64)&len, 0, 0) == 0)
			for (u64 p = 0; p + 120 <= len;) {
				unsigned short ml = *(unsigned short *)(big + p);
				int f = *(int *)(big + p + 8);
				const unsigned char *sa = (const unsigned char *)big + p + 92;
				if (ml < 92 || p + ml > len) break;
				if (sa[1] == 30 && sa[8] == 0xfe && sa[9] == 0x80 && (f & 0x1000000) && *(unsigned short *)(big + p + 4) == idx) scopedll++;
				p += ml;
			}
		check("NET_RT_DUMP: fe80::%epair9a is RTF_IFSCOPE", scopedll == 1);
	}
	out("necp: "); num(bad); out(" failure(s)\n");
	dsys(SYS_exit, bad, 0, 0, 0, 0, 0);
}

#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n\tud2\n");
#else
__asm__(".globl _start\n_start:\n\tbl cmain\n\tbrk #0\n");
#endif
