/*
 * necpprobe: what the kernel answers to NECP (necp_open, necp_client_action, necp_session_*, necp_match_policy) and to the network agent kernel control, printed TLV by
 * TLV.  Built on the Mac (clang necpprobe.c -o necpprobe), run as root on macOS and on pearOS, and the outputs compared (golden/mac-necpprobe.txt).  Only raw system calls
 * and the structures of XNU's private headers, written out here.
 */
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>

#define SYS_necp_match_policy_	460
#define SYS_necp_open_		501
#define SYS_necp_client_action_	502
#define SYS_necp_session_open_	522
#define SYS_necp_session_action_ 523

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static uint8_t tb[4096];
static uint32_t tl;
static void put(uint8_t type, const void *v, uint32_t len) { tb[tl] = type; memcpy(tb + tl + 1, &len, 4); memcpy(tb + tl + 5, v, len); tl += 5 + len; }
static void put32(uint8_t type, uint32_t v) { put(type, &v, 4); }
static void putstr(uint8_t type, const char *s) { put(type, s, (uint32_t)strlen(s) + 1); }
/* 201: struct necp_client_endpoint (a union of 28 bytes); 12, 13: struct necp_policy_condition_addr (prefix, sockaddr union) */
static void putaddr(uint8_t type, const char *a, int port)
{
	struct { uint8_t prefix; union { struct sockaddr_in s; uint8_t pad[28]; } u; } __attribute__((packed)) v;

	memset(&v, 0, sizeof(v));
	v.prefix = 32;
	v.u.s = (struct sockaddr_in){ .sin_len = sizeof(struct sockaddr_in), .sin_family = AF_INET, .sin_port = htons(port) };
	v.u.s.sin_addr.s_addr = inet_addr(a);
	if (type >= 200) put(type, &v.u, sizeof(v.u)); else put(type, &v, sizeof(v));
}

static void hex(const uint8_t *p, uint32_t n) { for (uint32_t i = 0; i < n; i++) printf("%02x", p[i]); }
static void dump(const uint8_t *b, int n)
{
	int off = 0; uint32_t l;
	while (off + 5 <= n) {
		memcpy(&l, b + off + 1, 4);
		if (l > (uint32_t)(n - off - 5)) break;
		printf("    tlv %u len %u ", b[off], l);
		/* client, flow and agent ids are random */
		if (b[off] == 1 && l == 16) printf("<uuid>"); else hex(b + off + 5, l);
		printf("\n");
		off += 5 + l;
	}
	if (off != n) { printf("    rest "); hex(b + off, n - off); printf("\n"); }
}
static const char *err(long r) { static char s[32]; if (r >= 0) snprintf(s, sizeof(s), "%ld", r); else snprintf(s, sizeof(s), "-1 errno %d", errno); return s; }

static int nfd;
static void client(const char *name)
{
	uint8_t id[16], res[4096];
	long r;

	printf("client %s\n", name);
	r = syscall(SYS_necp_client_action_, nfd, 1, id, (size_t)16, tb, (size_t)tl);
	if (r != 0) { printf("  add %s\n", err(r)); tl = 0; return; }
	r = syscall(SYS_necp_client_action_, nfd, 4, id, (size_t)16, res, sizeof(res));
	printf("  result %s\n", r > 0 ? "ok" : err(r));
	if (r > 0) dump(res, (int)r);
	syscall(SYS_necp_client_action_, nfd, 2, id, (size_t)16, NULL, (size_t)0);
	tl = 0;
}
static void clients(void)
{
	tl = 0; client("empty");
	putaddr(201, "10.0.2.2", 80); client("gateway");
	putaddr(201, "127.0.0.1", 80); client("loopback");
	putaddr(201, "93.184.215.14", 443); client("internet");
	putaddr(201, "10.0.2.2", 80); putstr(9, "en0"); client("bound en0");
	putaddr(201, "10.0.2.2", 80); putstr(9, "lo0"); client("bound lo0");
	{ uint8_t t = 2; putaddr(201, "10.0.2.2", 80); put(101, &t, 1); client("no wired"); }
	putaddr(201, "10.0.2.2", 80); putstr(100, "en0"); client("prohibit en0");
	{ uint8_t t = 3; putaddr(201, "10.0.2.2", 80); put(111, &t, 1); client("require wifi"); }
	{ uint8_t t = 2; putaddr(201, "10.0.2.2", 80); put(111, &t, 1); client("require wired"); }
	putaddr(13, "10.0.2.2", 80); client("remote address 13");
	putaddr(13, "127.0.0.1", 80); client("loopback 13");
	putaddr(13, "93.184.215.14", 443); client("internet 13");
	putaddr(13, "10.0.2.15", 80); client("own address 13");
	putaddr(13, "10.0.2.2", 80); putstr(9, "en0"); client("bound en0 13");
	putaddr(13, "127.0.0.1", 80); putstr(9, "en0"); client("loopback bound en0 13");
	{ uint32_t f = 0x04; put32(250, f); client("listener"); }
	putaddr(201, "10.0.2.15", 80); client("own address");
	putstr(9, "lo0"); client("path monitor bound lo0");
}

static int sfd = -1;
static long sact(int action, const void *in, size_t inlen, void *out, size_t outlen)
{
	return syscall(SYS_necp_session_action_, sfd, action, in, inlen, out, outlen);
}
/* a policy: order, result (type, parameter), one condition (type, flags, value) */
static uint32_t policy(uint32_t order, uint8_t rtype, const void *rp, uint32_t rlen, uint8_t ctype, uint8_t cflags, const void *cv, uint32_t clen)
{
	uint8_t res[64], cond[128];
	uint32_t id = 0;
	long r;

	res[0] = rtype; if (rlen) memcpy(res + 1, rp, rlen);
	cond[0] = ctype; cond[1] = cflags; if (clen) memcpy(cond + 2, cv, clen);
	tl = 0; put32(2, order); put(4, res, 1 + rlen); put(3, cond, 2 + clen);
	r = sact(1, tb, tl, &id, sizeof(id));
	printf("  add result %u condition %u -> %s id %u\n", rtype, ctype, err(r), id);
	tl = 0;
	return id;
}
static void match(const char *name)
{
	/* struct necp_aggregate_result is printed up to the agents: result, parameter, filter unit, divert unit, routed interface, policy id, skip id */
	uint8_t out[2048];
	long r;

	memset(out, 0, sizeof(out));
	r = syscall(SYS_necp_match_policy_, tb, (size_t)tl, out);
	printf("  match %s -> %s", name, err(r));
	if (r == 0) { uint32_t w[7]; memcpy(w, out, sizeof(w)); printf(" result %u param %u filter %u divert %u routed %u policy %s skip %u", w[0], w[1], w[2], w[3], w[4], w[5] ? "set" : "0", w[6]); }
	printf("\n");
	tl = 0;
}
static int tcp(const char *a, int port)
{
	struct sockaddr_in s = { .sin_len = sizeof(s), .sin_family = AF_INET, .sin_port = htons(port) };
	int fd = socket(AF_INET, SOCK_STREAM, 0), r, e;

	s.sin_addr.s_addr = inet_addr(a);
	r = connect(fd, (struct sockaddr *)&s, sizeof(s));
	e = r ? errno : 0;
	close(fd);
	return e;
}

static void sessions(void)
{
	uint32_t prio = 4, id1, id2, ids[64];
	uint16_t port;
	struct { uint8_t prefix; struct sockaddr_in s; uint8_t rest[12]; } __attribute__((packed)) ad = { 32, { .sin_len = sizeof(struct sockaddr_in), .sin_family = AF_INET } };
	uint8_t out[4096];
	long r;

	sfd = (int)syscall(SYS_necp_session_open_, 0);
	printf("session open %s\n", sfd >= 0 ? "ok" : err(sfd));
	if (sfd < 0) return;
	printf("  unknown action %s\n", err(sact(99, NULL, 0, NULL, 0)));
	printf("  client action on it %s\n", err(syscall(SYS_necp_client_action_, sfd, 5, NULL, (size_t)0, out, sizeof(out))));
	printf("  priority %s\n", err(sact(7, &prio, sizeof(prio), NULL, 0)));
	printf("  add empty %s\n", err(sact(1, NULL, 0, &id1, 4)));
	tl = 0; put32(2, 10); printf("  add without result %s\n", err(sact(1, tb, tl, &id1, 4))); tl = 0;
	ad.s.sin_addr.s_addr = inet_addr("203.0.113.7");
	id1 = policy(10, 3, NULL, 0, 13, 0, &ad, sizeof(ad));		/* drop remote address */
	port = 6; id2 = policy(20, 1, NULL, 0, 11, 0, &port, 2);	/* pass tcp */
	policy(30, 3, NULL, 0, 99, 0, NULL, 0);				/* bad condition */
	policy(30, 99, NULL, 0, 0, 0, NULL, 0);				/* bad result */
	r = sact(5, NULL, 0, ids, sizeof(ids));
	printf("  list %s\n", err(r)); 	printf("  apply %s\n", err(sact(4, NULL, 0, NULL, 0)));
	r = sact(5, NULL, 0, out, sizeof(out)); printf("  list after apply %s\n", err(r));
	r = sact(2, &id1, 4, out, sizeof(out)); printf("  get %s\n", err(r));
	{ int off = 0; uint32_t l; while (r == 0 && off + 5 <= 200) { memcpy(&l, out + off + 1, 4); if (!out[off] || l > 100) break; printf("    tlv %u len %u ", out[off], l); hex(out + off + 5, l); printf("\n"); off += 5 + l; } }
	{ uint32_t bad = 9999; printf("  get unknown %s\n", err(sact(2, &bad, 4, out, sizeof(out)))); printf("  delete unknown %s\n", err(sact(3, &bad, 4, NULL, 0))); }
	printf("  connect to the dropped address: errno %d\n", tcp("203.0.113.7", 80));
	putaddr(13, "203.0.113.7", 80); match("dropped");
	putaddr(13, "10.0.2.2", 80); match("other");
	putaddr(13, "203.0.113.7", 80); client("dropped by policy");
	{ uint32_t sc = if_nametoindex("lo0"); (void)sc; }
	policy(5, 12, "lo0", 4, 13, 0, &ad, sizeof(ad));		/* scoped, before the drop */
	sact(4, NULL, 0, NULL, 0);
	putaddr(13, "203.0.113.7", 80); client("scoped by policy");
	printf("  delete all %s\n", err(sact(6, NULL, 0, NULL, 0)));
	sact(4, NULL, 0, NULL, 0);
	putaddr(13, "203.0.113.7", 80); client("after delete all");
	printf("  lock %s\n", err(sact(8, NULL, 0, NULL, 0)));
	close(sfd);
}

/* ---- network agents: the kernel control com.apple.net.netagent ---- */
struct ctl_info_ { uint32_t id; char name[96]; };
struct sockaddr_ctl_ { uint8_t len, family; uint16_t sysaddr; uint32_t id, unit, res[5]; };
#define CTLIOCGINFO_ _IOWR('N', 3, struct ctl_info_)
struct netagent_ { uint8_t uuid[16]; char domain[32], type[32], desc[128]; uint32_t flags, data_size; uint8_t data[8]; };

static void agents(void)
{
	struct ctl_info_ ci = { 0, "com.apple.net.netagent" };
	struct sockaddr_ctl_ sa = { .len = sizeof(sa), .family = 32, .sysaddr = 2 };
	struct netagent_ a = { .domain = "pearos.test", .type = "probe", .desc = "necpprobe", .flags = 0x2 | 0x8, .data_size = 8, .data = { 1, 2, 3, 4, 5, 6, 7, 8 } };
	uint8_t msg[1024], out[1024];
	struct pollfd pf;
	int fd = socket(32, SOCK_DGRAM, 2);
	long r;

	printf("netagent socket %s\n", fd >= 0 ? "ok" : err(fd));
	if (fd < 0) return;
	printf("  ctl info %s\n", err(ioctl(fd, CTLIOCGINFO_, &ci)));
	sa.id = ci.id;
	printf("  connect %s\n", err(connect(fd, (struct sockaddr *)&sa, sizeof(sa))));
	for (int i = 0; i < 16; i++) a.uuid[i] = 0xa0 + i;
	printf("  register %s\n", err(setsockopt(fd, 2, 1, &a, sizeof(a))));
	printf("  register again %s\n", err(setsockopt(fd, 2, 1, &a, sizeof(a))));
	r = syscall(SYS_necp_client_action_, nfd, 8, a.uuid, (size_t)16, out, sizeof(out));
	printf("  necp copy agent %s", err(r));
	if (r >= 0) { printf(" "); hex(out + 16, 32 + 32); printf(" "); hex(out + 208, 16); }
	printf("\n");
	tl = 0; putaddr(201, "10.0.2.2", 80); put(112, a.uuid, 16); client("require the agent");
	tl = 0; putaddr(201, "10.0.2.2", 80); put(103, "pearos.test\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0probe\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 64); client("prohibit the agent type");
	/* trigger through necp: the agent gets a message */
	{
		uint8_t id[16];
		tl = 0; putaddr(201, "10.0.2.2", 80);
		syscall(SYS_necp_client_action_, nfd, 1, id, (size_t)16, tb, (size_t)tl);
		tl = 0; put(130, a.uuid, 16);
		printf("  necp trigger %s\n", err(syscall(SYS_necp_client_action_, nfd, 7, id, (size_t)16, tb, (size_t)tl)));
		pf.fd = fd; pf.events = POLLIN;
		if (poll(&pf, 1, 1000) == 1 && (r = recv(fd, msg, sizeof(msg), 0)) >= 16) printf("  message type %u flags %u len %ld\n", msg[0], msg[1], r);
		else printf("  no message\n");
		syscall(SYS_necp_client_action_, nfd, 2, id, (size_t)16, NULL, (size_t)0);
		tl = 0;
	}
	printf("  unregister %s\n", err(setsockopt(fd, 2, 2, NULL, 0)));
	printf("  necp copy agent after %s\n", err(syscall(SYS_necp_client_action_, nfd, 8, a.uuid, (size_t)16, out, sizeof(out))));
	close(fd);
}

int
main(void)
{
	nfd = (int)syscall(SYS_necp_open_, 0);
	printf("necp_open %s\n", nfd >= 0 ? "ok" : err(nfd));
	printf("en0 index %u lo0 index %u\n", if_nametoindex("en0"), if_nametoindex("lo0"));
	{
		uint32_t ix = if_nametoindex("en0"); uint8_t d[128]; long r;
		r = syscall(SYS_necp_client_action_, nfd, 9, &ix, (size_t)4, d, sizeof(d));
		printf("copy interface %s", err(r)); if (r >= 0) { printf(" "); hex(d, sizeof(d)); } printf("\n");
		ix = 999; printf("copy interface unknown %s\n", err(syscall(SYS_necp_client_action_, nfd, 9, &ix, (size_t)4, d, sizeof(d))));
		printf("bad action %s\n", err(syscall(SYS_necp_client_action_, nfd, 99, &ix, (size_t)4, d, sizeof(d))));
	}
	clients();
	sessions();
	agents();
	return 0;
}
