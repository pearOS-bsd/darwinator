/*
 * NECP policy sessions of XNU: necp_session_open (522), necp_session_action (523) and necp_match_policy (460), the way NetworkExtension (nesessionmanager, nehelper)
 * tells the kernel what traffic is dropped, tunnelled, scoped to an interface or handed to a network agent.  A session holds policies (an order, a result, conditions,
 * route rules); they act after POLICY_APPLY_ALL.  Sessions are ordered by their priority, policies by their order; the first policy whose conditions all hold and
 * whose result ends the search wins (XNU: necp.c).  The results act on NECP clients, necp_match_policy and on the sockets of Darwin programs at connect and sendto.
 * A session needs root (XNU: a platform binary that is root or has the entitlement).  Domain filters and domain tries are kept and listed but a policy with such a
 * condition does not match.  BSD-2-Clause, pearOS.
 */
#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/stat.h>
#include <sys/user.h>
#include <sys/ucred.h>
#include <sys/sysctl.h>
#include <net/if.h>
#include <net/if_var.h>
#include <net/if_private.h>
#include <net/vnet.h>
#include <netinet/in.h>

#include "darwinator.h"
#include "darwin_abi.h"
#include "net_xnu.h"
#include "necp.h"

static MALLOC_DEFINE(M_NECP_POL, "darwin_necppol", "darwinator NECP policies");

#define	SESSION_ACTION_POLICY_ADD		1
#define	SESSION_ACTION_POLICY_GET		2
#define	SESSION_ACTION_POLICY_DELETE		3
#define	SESSION_ACTION_APPLY_ALL		4
#define	SESSION_ACTION_LIST_ALL			5
#define	SESSION_ACTION_DELETE_ALL		6
#define	SESSION_ACTION_SET_PRIORITY		7
#define	SESSION_ACTION_LOCK_TO_PROC		8
#define	SESSION_ACTION_REGISTER_SERVICE		9
#define	SESSION_ACTION_UNREGISTER_SERVICE	10
#define	SESSION_ACTION_DUMP_ALL			11
#define	SESSION_ACTION_ADD_FILTER		12
#define	SESSION_ACTION_REMOVE_FILTER		13
#define	SESSION_ACTION_REMOVE_ALL_FILTERS	14
#define	SESSION_ACTION_ADD_TRIE			15
#define	SESSION_ACTION_REMOVE_TRIE		16
#define	SESSION_ACTION_REMOVE_ALL_TRIES		17
#define	SESSION_ACTION_DUMP_TRIES		18

#define	TLV_POLICY_ORDER		2
#define	TLV_POLICY_CONDITION		3
#define	TLV_POLICY_RESULT		4
#define	TLV_POLICY_ID			5
#define	TLV_ROUTE_RULE			10
#define	TLV_POLICY_OWNER		100
#define	TLV_POLICY_DUMP			101
#define	TLV_POLICY_RESULT_STRING	102
#define	TLV_POLICY_SESSION_ORDER	103

#define	ROUTE_RULE_DENY_INTERFACE	1
#define	ROUTE_RULE_ALLOW_INTERFACE	2
#define	ROUTE_RULE_DENY_TYPE		8

#define	MAX_TLV_BUFFER			16384
#define	MAX_POLICIES			4096
#define	MAX_FILTERS			64
#define	PRIORITY_DEFAULT		10
#define	PRIORITY_LAST			11

struct necp_policy {
	TAILQ_ENTRY(necp_policy) link;
	uint32_t	id, order;
	uint8_t		*cond, *rules, *result;
	uint32_t	condlen, ruleslen, resultlen;
	bool		applied, dead;
};

struct necp_session {
	TAILQ_ENTRY(necp_session) link;
	TAILQ_HEAD(, necp_policy) policies;	/* by order */
	uint32_t	unit, priority, next_id;
	bool		locked;
	pid_t		pid;
	struct vnode	*exec;
	uint32_t	next_filter, nfilters, ntries;
	uint32_t	filters[MAX_FILTERS];
	struct trie_head { uint32_t id, h[9]; } tries[8];
};

static TAILQ_HEAD(, necp_session) necp_sessions = TAILQ_HEAD_INITIALIZER(necp_sessions);	/* by priority, then control unit */
static struct mtx necp_pol_mtx;
MTX_SYSINIT(darwin_necp_pol, &necp_pol_mtx, "darwin necp policy", MTX_DEF);
u_int darwin_necp_npolicies;
static u_int necp_total;

/* ---- TLVs ---- */

/* the next TLV of a type at or after *off; its value, *len and *off behind it */
static const uint8_t *
tlv_next(const uint8_t *b, uint32_t blen, uint32_t *off, int type, uint32_t *len)
{
	uint32_t o = *off, l;

	while (o + 5 <= blen) {
		memcpy(&l, b + o + 1, 4);
		if (l > blen - o - 5)
			break;
		if (type < 0 || b[o] == type) {
			*len = l;
			*off = o + 5 + l;
			return (b + o + 5);
		}
		o += 5 + l;
	}
	return (NULL);
}

static uint32_t
tlv_add(uint8_t *b, uint32_t off, uint8_t type, const void *v, uint32_t len)
{
	b[off] = type;
	memcpy(b + off + 1, &len, 4);
	if (len > 0)
		memcpy(b + off + 5, v, len);
	return (off + 5 + len);
}

/* ---- validation (necp_policy_result_is_valid, necp_policy_condition_is_valid) ---- */

static bool
result_is_valid(const uint8_t *r, uint32_t len)
{
	uint32_t p = len > 0 ? len - 1 : 0;

	if (len == 0)
		return (false);
	switch (r[0]) {
	case NECP_RESULT_PASS:
	case NECP_RESULT_DROP:
		return (p == 0 || p == 4);
	case NECP_RESULT_ROUTE_RULES:
	case NECP_RESULT_SCOPED_DIRECT:
	case NECP_RESULT_ALLOW_UNENTITLED:
		return (true);
	case NECP_RESULT_SKIP:
	case NECP_RESULT_SOCKET_DIVERT:
	case NECP_RESULT_SOCKET_FILTER:
		return (p >= 4);
	case NECP_RESULT_IP_TUNNEL:
		return (p > 4);
	case NECP_RESULT_SOCKET_SCOPED:
		return (p > 0);
	case NECP_RESULT_USE_NETAGENT:
	case NECP_RESULT_NETAGENT_SCOPED:
	case NECP_RESULT_REMOVE_NETAGENT:
		return (p >= 16);
	case NECP_RESULT_REMOVE_AGENT_TYPE:
		return (p >= sizeof(struct necp_agent_type));
	}
	return (false);
}

static bool
addr_ok(const uint8_t *a, uint32_t len)
{
	return (len >= 16 && ((a[0] == 16 && a[1] == AF_INET) || (len >= 28 && a[0] == 28 && a[1] == NXNU_AF_INET6)));
}

/* c: type, flags, value */
static bool
condition_is_valid(const uint8_t *c, uint32_t len, uint8_t rtype)
{
	bool no_ip = rtype == NECP_RESULT_SOCKET_DIVERT || rtype == NECP_RESULT_SOCKET_FILTER || rtype == NECP_RESULT_SOCKET_SCOPED ||
	    rtype == NECP_RESULT_ROUTE_RULES || rtype == NECP_RESULT_USE_NETAGENT || rtype == NECP_RESULT_NETAGENT_SCOPED ||
	    rtype == NECP_RESULT_SCOPED_DIRECT || rtype == NECP_RESULT_ALLOW_UNENTITLED || rtype == NECP_RESULT_REMOVE_NETAGENT ||
	    rtype == NECP_RESULT_REMOVE_AGENT_TYPE;
	uint32_t n = len >= 2 ? len - 2 : 0;
	const uint8_t *v = c + 2;
	bool neg;

	if (len == 0)
		return (false);
	neg = len >= 2 && (c[1] & NECP_COND_NEGATIVE) != 0;
	switch (c[0]) {
	case NECP_COND_APPLICATION:
	case NECP_COND_REAL_APPLICATION:
		return (!neg && n >= 16);
	case NECP_COND_DOMAIN:
	case NECP_COND_ACCOUNT:
	case NECP_COND_BOUND_INTERFACE:
	case NECP_COND_SIGNING_ID:
	case NECP_COND_URL:
		return (n > 0);
	case NECP_COND_TRAFFIC_CLASS:
		return (n >= 8);
	case NECP_COND_DEFAULT:
	case NECP_COND_ALL_INTERFACES:
	case NECP_COND_ENTITLEMENT:
	case NECP_COND_HAS_CLIENT:
		return (!neg);
	case NECP_COND_SDK_VERSION:
		return (!neg && n >= 12);
	case NECP_COND_IP_PROTOCOL:
	case NECP_COND_FLOW_IP_PROTOCOL:
	case NECP_COND_SCHEME_PORT:
	case NECP_COND_PF_TAGS:
		return (n >= 2);
	case NECP_COND_PID:
	case NECP_COND_UID:
	case NECP_COND_REAL_UID:
	case NECP_COND_DOMAIN_FILTER:
		return (n >= 4);
	case NECP_COND_LOCAL_ADDR:
	case NECP_COND_REMOTE_ADDR:
		return (!no_ip && n >= 29 && addr_ok(v + 1, n - 1));
	case NECP_COND_FLOW_LOCAL_ADDR:
	case NECP_COND_FLOW_REMOTE_ADDR:
		return (n >= 29 && addr_ok(v + 1, n - 1));
	case NECP_COND_LOCAL_ADDR_RANGE:
	case NECP_COND_REMOTE_ADDR_RANGE:
		return (!no_ip && n >= 56 && addr_ok(v, 28) && addr_ok(v + 28, 28));
	case NECP_COND_FLOW_LOCAL_RANGE:
	case NECP_COND_FLOW_REMOTE_RANGE:
		return (n >= 56 && addr_ok(v, 28) && addr_ok(v + 28, 28));
	case NECP_COND_AGENT_TYPE:
		return (!neg && n >= sizeof(struct necp_agent_type));
	case NECP_COND_BOUND_IF_FLAGS:
		return (n >= 12);
	case NECP_COND_LOCAL_NETWORKS:
	case NECP_COND_CLIENT_FLAGS:
	case NECP_COND_FLOW_LOCAL_EMPTY:
	case NECP_COND_FLOW_REMOTE_EMPTY:
	case NECP_COND_FLOW_IS_LOOPBACK:
	case NECP_COND_PLATFORM_BINARY:
	case NECP_COND_DELEGATE_PLATFORM:
		return (true);
	}
	return (false);
}

/* ---- matching ---- */

/* the first "bits" bits of an XNU sockaddr in a policy against a FreeBSD one; port 0 in the policy: any */
static int
addr_cmp(const uint8_t *x, const struct sockaddr_storage *s, const uint8_t **a, const uint8_t **b)
{
	if (x[1] == AF_INET && s->ss_family == AF_INET) {
		*a = x + 4;
		*b = (const uint8_t *)&((const struct sockaddr_in *)s)->sin_addr;
		return (4);
	}
	if (x[1] == NXNU_AF_INET6 && s->ss_family == AF_INET6) {
		*a = x + 8;
		*b = (const uint8_t *)&((const struct sockaddr_in6 *)s)->sin6_addr;
		return (16);
	}
	return (0);
}

static bool
port_matches(const uint8_t *x, const struct sockaddr_storage *s)
{
	uint16_t p, q;

	memcpy(&p, x + 2, 2);
	q = s->ss_family == AF_INET ? ((const struct sockaddr_in *)s)->sin_port : ((const struct sockaddr_in6 *)s)->sin6_port;
	return (p == 0 || p == q);
}

static bool
addr_in_prefix(const uint8_t *x, int bits, const struct sockaddr_storage *s)
{
	const uint8_t *a, *b;
	int i, n = addr_cmp(x, s, &a, &b);

	if (n == 0 || !port_matches(x, s))
		return (false);
	bits = MIN(bits, n * 8);
	for (i = 0; i < bits / 8; i++)
		if (a[i] != b[i])
			return (false);
	return ((bits & 7) == 0 || ((a[i] ^ b[i]) & (0xff << (8 - (bits & 7)))) == 0);
}

static bool
addr_in_range(const uint8_t *lo, const uint8_t *hi, const struct sockaddr_storage *s)
{
	const uint8_t *a, *b;
	int n = addr_cmp(lo, s, &a, &b);

	if (n == 0 || memcmp(b, a, n) < 0)
		return (false);
	n = addr_cmp(hi, s, &a, &b);
	return (n != 0 && memcmp(b, a, n) <= 0);
}

/* name is dom or ends in ".dom" */
static bool
domain_matches(const char *name, uint32_t nlen, const uint8_t *dom, uint32_t dlen, bool exact)
{
	while (dlen > 0 && dom[dlen - 1] == '\0')
		dlen--;
	while (nlen > 0 && (name[nlen - 1] == '\0' || name[nlen - 1] == '.'))
		nlen--;
	if (dlen == 0 || nlen < dlen || strncasecmp(name + nlen - dlen, (const char *)dom, dlen) != 0)
		return (false);
	return (nlen == dlen || (!exact && name[nlen - dlen - 1] == '.'));
}

static bool
string_param(const struct necp_info *i, int type, const uint8_t *v, uint32_t n, bool domain, bool exact)
{
	uint32_t off = 0, l;
	const uint8_t *p;

	if (i->tlv == NULL || (p = tlv_next(i->tlv, i->tlvlen, &off, type, &l)) == NULL)
		return (false);
	if (domain)
		return (domain_matches((const char *)p, l, v, n, exact));
	while (n > 0 && v[n - 1] == '\0')
		n--;
	while (l > 0 && p[l - 1] == '\0')
		l--;
	return (l == n && memcmp(p, v, n) == 0);
}

/* does one condition hold (before the negative flag)?  c: type, flags, value */
static bool
condition_holds(const struct necp_info *i, const uint8_t *c, uint32_t len)
{
	uint32_t n = len >= 2 ? len - 2 : 0, x, y;
	const uint8_t *v = c + 2;
	uint16_t s;

	switch (c[0]) {
	case NECP_COND_DEFAULT:
	case NECP_COND_ALL_INTERFACES:
		return (true);
	case NECP_COND_APPLICATION:
	case NECP_COND_REAL_APPLICATION: {
		uint32_t off = 0, l;
		const uint8_t *p;

		return (i->tlv != NULL && (p = tlv_next(i->tlv, i->tlvlen, &off, c[0], &l)) != NULL && l >= 16 && memcmp(p, v, 16) == 0);
	}
	case NECP_COND_DOMAIN:
		return (string_param(i, c[0], v, n, true, (c[1] & NECP_COND_EXACT) != 0));
	case NECP_COND_ACCOUNT:
	case NECP_COND_URL:
		return (string_param(i, c[0], v, n, false, false));
	case NECP_COND_PID:
		memcpy(&x, v, 4);
		return ((pid_t)x == i->pid);
	case NECP_COND_UID:
		memcpy(&x, v, 4);
		return (x == i->uid);
	case NECP_COND_REAL_UID:
		memcpy(&x, v, 4);
		return (x == i->ruid);
	case NECP_COND_BOUND_INTERFACE: {
		char name[IFNAMSIZ] = { 0 };
		struct epoch_tracker et;
		struct ifnet *ifp;
		bool r = false;

		memcpy(name, v, MIN(n, IFNAMSIZ - 1));
		NET_EPOCH_ENTER(et);
		if (i->bound != 0 && (ifp = ifnet_byindex(i->bound)) != NULL)
			r = strcmp(ifp->if_xname, name) == 0;
		NET_EPOCH_EXIT(et);
		return (r);
	}
	case NECP_COND_TRAFFIC_CLASS:
		memcpy(&x, v, 4);
		memcpy(&y, v + 4, 4);
		return (i->traffic_class >= x && i->traffic_class <= y);
	case NECP_COND_IP_PROTOCOL:
	case NECP_COND_FLOW_IP_PROTOCOL:
		memcpy(&s, v, 2);
		return (s == i->protocol);
	case NECP_COND_LOCAL_ADDR:
	case NECP_COND_FLOW_LOCAL_ADDR:
		return (addr_in_prefix(v + 1, v[0], &i->local));
	case NECP_COND_REMOTE_ADDR:
	case NECP_COND_FLOW_REMOTE_ADDR:
		return (addr_in_prefix(v + 1, v[0], &i->remote));
	case NECP_COND_LOCAL_ADDR_RANGE:
	case NECP_COND_FLOW_LOCAL_RANGE:
		return (addr_in_range(v, v + 28, &i->local));
	case NECP_COND_REMOTE_ADDR_RANGE:
	case NECP_COND_FLOW_REMOTE_RANGE:
		return (addr_in_range(v, v + 28, &i->remote));
	case NECP_COND_HAS_CLIENT:
		return (i->has_client);
	case NECP_COND_LOCAL_NETWORKS:
		return (i->on_link);
	case NECP_COND_CLIENT_FLAGS:
		x = 0;
		if (n >= 4)
			memcpy(&x, v, 4);
		return (x == 0 ? i->client_flags != 0 : (i->client_flags & x) == x);
	case NECP_COND_FLOW_LOCAL_EMPTY:
		return (i->local.ss_family == 0);
	case NECP_COND_FLOW_REMOTE_EMPTY:
		return (i->remote.ss_family == 0);
	case NECP_COND_FLOW_IS_LOOPBACK:
		return ((i->remote.ss_family == AF_INET && (ntohl(((const struct sockaddr_in *)&i->remote)->sin_addr.s_addr) >> 24) == 127) ||
		    (i->remote.ss_family == AF_INET6 && IN6_IS_ADDR_LOOPBACK(&((const struct sockaddr_in6 *)&i->remote)->sin6_addr)));
	case NECP_COND_SCHEME_PORT: {
		uint32_t off = 0, l;
		const uint8_t *p;

		return (i->tlv != NULL && (p = tlv_next(i->tlv, i->tlvlen, &off, c[0], &l)) != NULL && l >= 2 && memcmp(p, v, 2) == 0);
	}
	default:		/* entitlement, agent type, platform binary, SDK version, signing identifier, filter tags, domain filter: nothing here has them */
		return (false);
	}
}

/*
 * All conditions of a policy.  Conditions of one type that are not negative are alternatives, every negative one must not hold (XNU makes one kernel policy per
 * domain, account or interface of a list).
 */
static bool
conditions_hold(const struct necp_info *i, const uint8_t *b, uint32_t blen)
{
	uint64_t want = 0, got = 0;
	uint32_t off = 0, l;
	const uint8_t *c;

	while ((c = tlv_next(b, blen, &off, -1, &l)) != NULL) {
		bool neg = l >= 2 && (c[1] & NECP_COND_NEGATIVE) != 0, holds = condition_holds(i, c, l);
		uint64_t bit = 1ull << (c[0] & 63);

		if (neg) {
			if (holds)
				return (false);
		} else {
			want |= bit;
			if (holds)
				got |= bit;
		}
	}
	return (want == got);
}

static u_int
ifindex_of(const uint8_t *name, uint32_t len)
{
	char n[IFNAMSIZ] = { 0 };
	struct epoch_tracker et;
	struct ifnet *ifp;
	u_int ix = 0;

	memcpy(n, name, MIN(len, IFNAMSIZ - 1));
	NET_EPOCH_ENTER(et);
	CK_STAILQ_FOREACH(ifp, &V_ifnet, if_link)
		if (strcmp(ifp->if_xname, n) == 0)
			ix = ifp->if_index;
	NET_EPOCH_EXIT(et);
	return (ix);
}

static void
agent_add(struct necp_aggregate *a, const uint8_t *uuid, uint32_t flags)
{
	int k;

	for (k = 0; k < NECP_MAX_NETAGENTS; k++) {
		static const uint8_t zero[16];

		if (memcmp(a->agents[k], uuid, 16) == 0)
			return;			/* a policy of higher rank spoke for this agent */
		if (memcmp(a->agents[k], zero, 16) == 0) {
			memcpy(a->agents[k], uuid, 16);
			a->agent_flags[k] = flags;
			return;
		}
	}
}

/*
 * The policies on one client or socket: fills result, parameter, filter unit, agents, policy id and skip id of the aggregate (the rest is untouched).  The current
 * vnet is set.
 */
void
necp_policy_match(const struct necp_info *i, struct necp_aggregate *a)
{
	struct necp_session *s;
	struct necp_policy *p;
	int removed_types = 0;

	a->result = NECP_RESULT_NONE;
	if (darwin_necp_npolicies == 0)
		return;
	mtx_lock(&necp_pol_mtx);
	TAILQ_FOREACH(s, &necp_sessions, link) {
		uint32_t skip_to = 0;

		TAILQ_FOREACH(p, &s->policies, link) {
			const uint8_t *r = p->result;
			uint32_t arg = 0, rlen = p->resultlen;

			if (!p->applied || p->order < skip_to || !conditions_hold(i, p->cond, p->condlen))
				continue;
			if (rlen >= 5)
				memcpy(&arg, r + 1, 4);
			switch (r[0]) {
			case NECP_RESULT_SKIP:
				a->skip_id = p->id;
				if (arg == 0)
					goto next_session;
				skip_to = arg;
				continue;
			case NECP_RESULT_SOCKET_FILTER:
				if (a->filter == 0)
					a->filter = arg;
				continue;
			case NECP_RESULT_USE_NETAGENT:
				agent_add(a, r + 1, 0);
				continue;
			case NECP_RESULT_NETAGENT_SCOPED:
				agent_add(a, r + 1, NECP_AGENT_USE_SCOPE);
				continue;
			case NECP_RESULT_REMOVE_NETAGENT:
				agent_add(a, r + 1, NECP_AGENT_USE_REMOVE);
				continue;
			case NECP_RESULT_REMOVE_AGENT_TYPE:
				if (removed_types < 4)
					memcpy(&a->remove_types[removed_types++], r + 1, sizeof(a->remove_types[0]));
				continue;
			case NECP_RESULT_ROUTE_RULES: {		/* a denied interface: dropped */
				uint32_t off = 0, l;
				const uint8_t *c;
				bool deny = false, spoke = false;

				while ((c = tlv_next(p->rules, p->ruleslen, &off, -1, &l)) != NULL && l >= 2) {
					uint32_t n = l - 2;

					if (c[0] != ROUTE_RULE_DENY_INTERFACE && c[0] != ROUTE_RULE_ALLOW_INTERFACE)
						continue;
					if (n == 0 && c[1] == 0) {	/* the default rule: used when no other speaks */
						if (!spoke)
							deny = c[0] == ROUTE_RULE_DENY_INTERFACE;
					} else if (n > 0 && i->bound != 0 && ifindex_of(c + 2, n) == i->bound) {
						deny = c[0] == ROUTE_RULE_DENY_INTERFACE;
						spoke = true;
					}
				}
				a->policy_id = p->id;
				a->result = deny ? NECP_RESULT_DROP : NECP_RESULT_PASS;
				goto out;
			}
			case NECP_RESULT_SOCKET_SCOPED:
				a->param = ifindex_of(r + 1, rlen - 1);
				break;
			case NECP_RESULT_IP_TUNNEL:
				a->param = rlen > 5 ? ifindex_of(r + 5, rlen - 5) : 0;
				break;
			default:
				a->param = arg;
				break;
			}
			a->policy_id = p->id;
			a->result = r[0];
			goto out;
		}
next_session:	;
	}
out:
	mtx_unlock(&necp_pol_mtx);
}

/* ---- sessions ---- */

static void
policy_free(struct necp_policy *p)
{
	free(p->cond, M_NECP_POL);
	free(p->rules, M_NECP_POL);
	free(p->result, M_NECP_POL);
	free(p, M_NECP_POL);
}

/* APPLY_ALL: new policies act, deleted ones go (lock held); returns the list to free */
static void
session_apply(struct necp_session *s, struct necp_policy **freed)
{
	struct necp_policy *p, *t;

	TAILQ_FOREACH_SAFE(p, &s->policies, link, t)
		if (p->dead) {
			if (p->applied)
				darwin_necp_npolicies--;
			necp_total--;
			TAILQ_REMOVE(&s->policies, p, link);
			p->link.tqe_next = *freed;
			*freed = p;
		} else if (!p->applied) {
			p->applied = true;
			darwin_necp_npolicies++;
		}
}

static void
policy_free_list(struct necp_policy *p)
{
	while (p != NULL) {
		struct necp_policy *n = p->link.tqe_next;

		policy_free(p);
		p = n;
	}
}

static void
session_insert(struct necp_session *s)
{
	struct necp_session *q;

	TAILQ_FOREACH(q, &necp_sessions, link)
		if (s->priority < q->priority || (s->priority == q->priority && s->unit < q->unit))
			break;
	if (q != NULL)
		TAILQ_INSERT_BEFORE(q, s, link);
	else
		TAILQ_INSERT_TAIL(&necp_sessions, s, link);
}

static int
session_close(struct file *fp, struct thread *td)
{
	struct necp_session *s = fp->f_data;
	struct necp_policy *p, *freed = NULL;

	mtx_lock(&necp_pol_mtx);
	TAILQ_FOREACH(p, &s->policies, link)
		p->dead = true;
	session_apply(s, &freed);
	TAILQ_REMOVE(&necp_sessions, s, link);
	mtx_unlock(&necp_pol_mtx);
	policy_free_list(freed);
	free(s, M_NECP_POL);
	fp->f_ops = &badfileops;
	darwin_necp_path_update();
	return (0);
}

static int
session_stat(struct file *fp, struct stat *sb, struct ucred *cred)
{
	memset(sb, 0, sizeof(*sb));
	sb->st_mode = S_IFCHR | 0600;
	return (0);
}

static int
session_kinfo(struct file *fp, struct kinfo_file *kif, struct filedesc *fdp)
{
	kif->kf_type = KF_TYPE_UNKNOWN;
	return (0);
}

static struct fileops session_fileops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = invfo_ioctl,
	.fo_poll = invfo_poll,
	.fo_kqfilter = invfo_kqfilter,
	.fo_stat = session_stat,
	.fo_close = session_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = session_kinfo,
};

static int
necp_session_open(struct thread *td, struct darwin_args *uap)
{
	struct necp_session *s, *q;
	struct file *fp;
	uint32_t unit;
	int error, fd;

	if (td->td_ucred->cr_uid != 0)
		return (EACCES);
	if ((error = falloc(td, &fp, &fd, O_CLOEXEC)) != 0)
		return (error);
	s = malloc(sizeof(*s), M_NECP_POL, M_WAITOK | M_ZERO);
	TAILQ_INIT(&s->policies);
	s->priority = PRIORITY_DEFAULT;
	mtx_lock(&necp_pol_mtx);
	for (unit = 1;; unit++) {		/* the lowest free control unit */
		TAILQ_FOREACH(q, &necp_sessions, link)
			if (q->unit == unit)
				break;
		if (q == NULL)
			break;
	}
	s->unit = unit;
	session_insert(s);
	mtx_unlock(&necp_pol_mtx);
	finit(fp, FREAD | FWRITE, DTYPE_NONE, s, &session_fileops);
	fdrop(fp, td);
	td->td_retval[0] = fd;
	return (0);
}

static struct necp_policy *
policy_find(struct necp_session *s, uint32_t id)
{
	struct necp_policy *p;

	TAILQ_FOREACH(p, &s->policies, link)
		if (p->id == id && !p->dead)
			return (p);
	return (NULL);
}

/* the TLVs of one type, packed again one after the other; NULL when one of them is not valid */
static int
gather(const uint8_t *b, uint32_t blen, int type, uint8_t **out, uint32_t *outlen)
{
	uint32_t off = 0, l, n = 0;
	const uint8_t *v;
	uint8_t *o = malloc(blen + 1, M_NECP_POL, M_WAITOK);

	while ((v = tlv_next(b, blen, &off, type, &l)) != NULL)
		if (l > 0)
			n = tlv_add(o, n, type, v, l);
	*out = o;
	*outlen = n;
	return (0);
}

static int
policy_add(struct necp_session *s, const uint8_t *b, uint32_t blen, uint32_t *id)
{
	struct necp_policy *p, *q;
	uint32_t off = 0, l, coff = 0, cl;
	const uint8_t *v, *c;
	bool def = false, other = false, app = false, realapp = false;

	if (necp_total >= MAX_POLICIES)
		return (ENOMEM);
	p = malloc(sizeof(*p), M_NECP_POL, M_WAITOK | M_ZERO);
	if ((v = tlv_next(b, blen, &off, TLV_POLICY_ORDER, &l)) == NULL || l < 4)
		goto bad;
	memcpy(&p->order, v, 4);
	off = 0;
	if ((v = tlv_next(b, blen, &off, TLV_POLICY_RESULT, &l)) == NULL || l > 1024 || !result_is_valid(v, l))
		goto bad;
	p->result = malloc(l, M_NECP_POL, M_WAITOK);
	memcpy(p->result, v, l);
	p->resultlen = l;
	gather(b, blen, TLV_ROUTE_RULE, &p->rules, &p->ruleslen);
	if (p->result[0] == NECP_RESULT_ROUTE_RULES && p->ruleslen == 0)
		goto bad;
	gather(b, blen, TLV_POLICY_CONDITION, &p->cond, &p->condlen);
	if (p->condlen == 0)
		goto bad;
	while ((c = tlv_next(p->cond, p->condlen, &coff, -1, &cl)) != NULL) {
		if (!condition_is_valid(c, cl, p->result[0]))
			goto bad;
		def |= c[0] == NECP_COND_DEFAULT;
		other |= c[0] != NECP_COND_DEFAULT;
		app |= c[0] == NECP_COND_APPLICATION;
		realapp |= c[0] == NECP_COND_REAL_APPLICATION;
		if (c[0] == NECP_COND_PID && cl >= 6 && memcmp(c + 2, "\0\0\0\0", 4) == 0 && p->result[0] != NECP_RESULT_PASS && p->result[0] != NECP_RESULT_SKIP)
			goto bad;		/* the kernel's traffic may only be passed */
	}
	if ((def && other) || (realapp && !app))
		goto bad;
	mtx_lock(&necp_pol_mtx);
	if (++s->next_id == 0)
		s->next_id = 1;
	p->id = s->next_id;
	TAILQ_FOREACH(q, &s->policies, link)
		if (p->order < q->order)
			break;
	if (q != NULL)
		TAILQ_INSERT_BEFORE(q, p, link);
	else
		TAILQ_INSERT_TAIL(&s->policies, p, link);
	necp_total++;
	*id = p->id;
	mtx_unlock(&necp_pol_mtx);
	return (0);
bad:
	policy_free(p);
	return (EINVAL);
}

static const char *
result_name(uint8_t r)
{
	static const char *const names[] = { "None", "Pass", "Skip", "Drop", "SocketDivert", "SocketFilter", "IPTunnel", "IPFilter", "Trigger", "TriggerIfNeeded",
	    "TriggerScoped", "NoTriggerScoped", "SocketScoped", "RouteRules", "UseNetAgent", "NetAgentScoped", "ScopedDirect", "AllowUnentitled",
	    "RemoveNetAgent", "RemoveNetAgentType" };

	return (r < nitems(names) ? names[r] : "Unknown");
}

/* DUMP_ALL: the length of what follows, then one TLV_POLICY_DUMP of TLVs per applied policy */
static int
session_dump(void *out, size_t outlen)
{
	struct necp_session *s;
	struct necp_policy *p;
	uint8_t *b, *one;
	uint32_t n = 4, m, order, total;
	const uint32_t cap = 256 * 1024;
	int error;

	b = malloc(cap, M_NECP_POL, M_WAITOK | M_ZERO);
	one = malloc(MAX_TLV_BUFFER + 512, M_NECP_POL, M_WAITOK | M_ZERO);
	mtx_lock(&necp_pol_mtx);
	TAILQ_FOREACH(s, &necp_sessions, link)
		TAILQ_FOREACH(p, &s->policies, link) {
			char owner[16];

			if (!p->applied || p->condlen + 512 > MAX_TLV_BUFFER)
				continue;
			m = tlv_add(one, 0, TLV_POLICY_ID, &p->id, 4);
			m = tlv_add(one, m, TLV_POLICY_ORDER, &p->order, 4);
			order = s->priority * 1000000 + s->unit;
			m = tlv_add(one, m, TLV_POLICY_SESSION_ORDER, &order, 4);
			m = tlv_add(one, m, TLV_POLICY_RESULT_STRING, result_name(p->result[0]), strlen(result_name(p->result[0])) + 1);
			snprintf(owner, sizeof(owner), "unit %u", s->unit);
			m = tlv_add(one, m, TLV_POLICY_OWNER, owner, strlen(owner) + 1);
			m = tlv_add(one, m, TLV_POLICY_CONDITION, p->cond, p->condlen);
			if (n + 5 + m <= cap)
				n = tlv_add(b, n, TLV_POLICY_DUMP, one, m);
		}
	mtx_unlock(&necp_pol_mtx);
	total = n - 4;
	memcpy(b, &total, 4);
	error = outlen < n ? EINVAL : copyout(b, out, n);
	free(one, M_NECP_POL);
	free(b, M_NECP_POL);
	return (error);
}

static int
session_action(struct thread *td, struct necp_session *s, uint32_t action, const void *in, size_t inlen, void *out, size_t outlen)
{
	struct necp_policy *p, *freed = NULL;
	uint8_t *b = NULL;
	uint32_t id = 0, v;
	int error = 0;

	if (s->locked && (td->td_proc->p_textvp != s->exec))
		return (EPERM);
	switch (action) {
	case SESSION_ACTION_POLICY_ADD:
		if (inlen == 0 || inlen > MAX_TLV_BUFFER || in == NULL || outlen < 4 || out == NULL)
			return (EINVAL);
		b = malloc(inlen, M_NECP_POL, M_WAITOK);
		if ((error = copyin(in, b, inlen)) == 0 && (error = policy_add(s, b, inlen, &id)) == 0)
			error = copyout(&id, out, 4);
		break;
	case SESSION_ACTION_POLICY_GET: {
		uint32_t n;

		if (inlen < 4 || in == NULL || copyin(in, &id, 4) != 0)
			return (EINVAL);
		b = malloc(2 * MAX_TLV_BUFFER + 1100, M_NECP_POL, M_WAITOK | M_ZERO);
		mtx_lock(&necp_pol_mtx);
		if ((p = policy_find(s, id)) == NULL) {
			error = ENOENT;
			n = 0;
		} else {
			n = tlv_add(b, 0, TLV_POLICY_ORDER, &p->order, 4);
			n = tlv_add(b, n, TLV_POLICY_RESULT, p->result, p->resultlen);
			memcpy(b + n, p->cond, p->condlen);
			n += p->condlen;
		}
		mtx_unlock(&necp_pol_mtx);
		if (error == 0)
			error = outlen < n || out == NULL ? EINVAL : copyout(b, out, n);
		break;
	}
	case SESSION_ACTION_POLICY_DELETE:
		if (inlen < 4 || in == NULL || copyin(in, &id, 4) != 0)
			return (EINVAL);
		mtx_lock(&necp_pol_mtx);
		if ((p = policy_find(s, id)) == NULL)
			error = ENOENT;
		else
			p->dead = true;
		mtx_unlock(&necp_pol_mtx);
		break;
	case SESSION_ACTION_APPLY_ALL:
		mtx_lock(&necp_pol_mtx);
		session_apply(s, &freed);
		mtx_unlock(&necp_pol_mtx);
		policy_free_list(freed);
		darwin_necp_path_update();
		break;
	case SESSION_ACTION_LIST_ALL: {
		uint32_t n = 0;

		b = malloc(MAX_POLICIES * 9, M_NECP_POL, M_WAITOK);
		mtx_lock(&necp_pol_mtx);
		TAILQ_FOREACH(p, &s->policies, link)
			if (!p->dead)
				n = tlv_add(b, n, TLV_POLICY_ID, &p->id, 4);
		mtx_unlock(&necp_pol_mtx);
		error = outlen < n || out == NULL ? EINVAL : copyout(b, out, n);
		break;
	}
	case SESSION_ACTION_DELETE_ALL:
		mtx_lock(&necp_pol_mtx);
		TAILQ_FOREACH(p, &s->policies, link)
			p->dead = true;
		mtx_unlock(&necp_pol_mtx);
		break;
	case SESSION_ACTION_SET_PRIORITY:
		if (inlen < 4 || in == NULL || copyin(in, &v, 4) != 0)
			return (EINVAL);
		mtx_lock(&necp_pol_mtx);
		if (v != s->priority && v <= PRIORITY_LAST) {
			TAILQ_REMOVE(&necp_sessions, s, link);
			s->priority = v;
			session_insert(s);
		}
		mtx_unlock(&necp_pol_mtx);
		darwin_necp_path_update();
		break;
	case SESSION_ACTION_LOCK_TO_PROC:
		s->locked = true;
		s->exec = td->td_proc->p_textvp;
		break;
	case SESSION_ACTION_REGISTER_SERVICE:
	case SESSION_ACTION_UNREGISTER_SERVICE:
		break;				/* XNU ignores them too */
	case SESSION_ACTION_DUMP_ALL:
		if (outlen == 0 || out == NULL)
			return (EINVAL);
		return (session_dump(out, outlen));
	case SESSION_ACTION_ADD_FILTER:
		if (inlen == 0 || in == NULL || outlen < 4 || out == NULL || s->nfilters >= MAX_FILTERS)
			return (EINVAL);
		id = ++s->next_filter;
		s->filters[s->nfilters++] = id;
		error = copyout(&id, out, 4);
		break;
	case SESSION_ACTION_REMOVE_FILTER:
		if (inlen < 4 || in == NULL || copyin(in, &id, 4) != 0)
			return (EINVAL);
		for (v = 0; v < s->nfilters && s->filters[v] != id; v++)
			;
		if (v == s->nfilters)
			return (ENOENT);
		s->filters[v] = s->filters[--s->nfilters];
		break;
	case SESSION_ACTION_REMOVE_ALL_FILTERS:
		s->nfilters = 0;
		break;
	case SESSION_ACTION_ADD_TRIE: {
		struct trie_head h;

		if (inlen < sizeof(h) || in == NULL || outlen < 4 || out == NULL || s->ntries >= nitems(s->tries))
			return (EINVAL);
		if (copyin(in, &h, sizeof(h)) != 0)
			return (EFAULT);
		h.id = ++s->next_filter;
		s->tries[s->ntries++] = h;
		error = copyout(&h.id, out, 4);
		break;
	}
	case SESSION_ACTION_REMOVE_TRIE:
		if (inlen < 4 || in == NULL || copyin(in, &id, 4) != 0)
			return (EINVAL);
		for (v = 0; v < s->ntries && s->tries[v].id != id; v++)
			;
		if (v == s->ntries)
			return (ENOENT);
		s->tries[v] = s->tries[--s->ntries];
		break;
	case SESSION_ACTION_REMOVE_ALL_TRIES:
		s->ntries = 0;
		break;
	case SESSION_ACTION_DUMP_TRIES: {
		uint8_t count = s->ntries;

		if (out == NULL || outlen < 1 + count * sizeof(s->tries[0]))
			return (EINVAL);
		if ((error = copyout(&count, out, 1)) == 0 && count > 0)
			error = copyout(s->tries, (char *)out + 1, count * sizeof(s->tries[0]));
		break;
	}
	default:
		error = EINVAL;
		break;
	}
	free(b, M_NECP_POL);
	return (error);
}

static int
necp_session_action(struct thread *td, struct darwin_args *uap)
{
	cap_rights_t rights;
	struct file *fp;
	int error;

	if ((error = fget(td, (int)uap->a[0], cap_rights_init_one(&rights, CAP_READ), &fp)) != 0)
		return (error);
	if (fp->f_ops != &session_fileops)
		error = EINVAL;
	else
		error = session_action(td, fp->f_data, (uint32_t)uap->a[1], (const void *)uap->a[2], (size_t)uap->a[3], (void *)uap->a[4], (size_t)uap->a[5]);
	fdrop(fp, td);
	return (error);
}

void
necp_policy_syscalls_init(void)
{
	necp_sysent(522, 1, (sy_call_t *)necp_session_open, "necp_session_open");
	necp_sysent(523, 6, (sy_call_t *)necp_session_action, "necp_session_action");
}

void
necp_policy_fini(void)
{
	/* the module cannot unload while a descriptor of ours is open (its processes are Mach-O) */
}
