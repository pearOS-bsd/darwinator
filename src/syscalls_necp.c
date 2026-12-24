/*
 * NECP (Network Extension Control Policy): necp_open (501) and necp_client_action (502), the way Network.framework asks the kernel about a path before it makes a socket.  A program
 * adds a client (a TLV list of parameters: the remote endpoint, the interface it wants ...), reads the result (which interface, whether the path is satisfied) and removes it.  The
 * sockets themselves are normal sockets; the kernel only keeps the clients and answers the path with the interface that the remote address is reachable on.
 *
 * This is the kernel side of the question "is there a path": the clients belong to the necp descriptor; the result of a client comes from FreeBSD's routing tables (the unscoped
 * one, or the interface's own table of net_xnu_scope.c) with the interface constraints of the parameters (bound, required type, prohibited); the descriptor is readable while a
 * client has a result that was not read, and the results are built again when routes, addresses or links change (XNU: necp_client.c, necp_fd_poll / necp_client_copy).  Also
 * COPY_PARAMETERS, COPY_LIST, COPY_INTERFACE, ADD_FLOW / REMOVE_FLOW (registration id and the statistics blocks), CLAIM, MAP_SYSCTLS (ENOTSUP).
 * The agent actions (trigger, assert, copy, use count) go to net_xnu_agent.c, the policies of necp_session_* and necp_match_policy are in syscalls_necp_policy.c.  A nexus
 * provider in user space gets the flows (ADD_FLOW with a nexus, REQUEST_NEXUS_INSTANCE) and assigns their results.  Not there: Skywalk's own channels and kernel
 * providers; no interface here says it has one, so Network.framework uses sockets.  The constants and the layout of the result are those of Apple's public header bsd/net/necp.h (APSL, read
 * for the numbers only; no code is copied).
 */
#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/kernel.h>
#include <sys/jail.h>
#include <sys/epoch.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/socket.h>
#include <sys/syscallsubr.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/queue.h>
#include <sys/event.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/poll.h>
#include <sys/selinfo.h>
#include <sys/stat.h>
#include <sys/user.h>
#include <sys/mman.h>
#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>
#include <net/if.h>
#include <net/if_var.h>
#include <net/if_private.h>
#include <net/if_types.h>
#include <net/vnet.h>
#include <net/route.h>
#include <net/route/nhop.h>
#include <netinet/in.h>
#include <netinet/in_var.h>
#include <netinet6/in6_var.h>

#include "darwinator.h"
#include "darwin_abi.h"
#include "net_xnu.h"

#include <sys/sysctl.h>
#include <sys/socketvar.h>
#include <sys/protosw.h>
#include <sys/time.h>

#include "necp.h"

SYSCTL_DECL(_kern_darwinator);
int darwin_necp_trace;
SYSCTL_INT(_kern_darwinator, OID_AUTO, necp_trace, CTLFLAG_RW, &darwin_necp_trace, 0, "1: log every necp_open / necp_client_action (action, sizes, result)");

static MALLOC_DEFINE(M_DARWIN_NECP, "darwin_necp", "darwinator NECP clients");

#define	NECP_ACTION_ADD			1
#define	NECP_ACTION_REMOVE		2
#define	NECP_ACTION_COPY_PARAMETERS	3
#define	NECP_ACTION_COPY_RESULT		4
#define	NECP_ACTION_COPY_LIST		5
#define	NECP_ACTION_REQUEST_NEXUS	6
#define	NECP_ACTION_AGENT		7
#define	NECP_ACTION_COPY_AGENT		8
#define	NECP_ACTION_COPY_INTERFACE	9
#define	NECP_ACTION_AGENT_USE		12
#define	NECP_ACTION_ACQUIRE_TOKEN	22
#define	NECP_ACTION_MAP_SYSCTLS		13
#define	NECP_ACTION_UPDATE_CACHE	14
#define	NECP_ACTION_COPY_UPDATED_RESULT	16
#define	NECP_ACTION_ADD_FLOW		17
#define	NECP_ACTION_REMOVE_FLOW		18
#define	NECP_ACTION_CLAIM		19
#define	NECP_ACTION_GET_INTERFACE_ADDRESS 21
#define	NECP_ACTION_COPY_UPDATED_RESULT_FINAL 26

#define	R_CLIENT_ID	1
#define	R_POLICY_RESULT	2
#define	R_POLICY_PARAM	3
#define	R_FILTER_UNIT	4
#define	R_FLAGS		7
#define	R_INTERFACE_INDEX	5
#define	R_NETAGENT	6
#define	R_INTERFACE_OPTION	9
#define	R_INTERFACE	8
#define	R_INTERFACE_DELTA	17
#define	R_LINK_QUALITY	218
#define	R_GATEWAY	212
#define	R_MTU		10
#define	R_LOCAL_ENDPOINT	200
#define	R_REMOTE_ENDPOINT	201

#define	RF_IS_LOCAL	0x0001
#define	RF_IS_DIRECT	0x0002
#define	RF_HAS_IPV4	0x0004
#define	RF_HAS_IPV6	0x0008
#define	RF_SATISFIED	0x0020
#define	RF_IS_GLOBAL	0x100000

#define	NECP_MAX_CLIENTS	4096
#define	NECP_MAX_PARAMS		16384
#define	NECP_RESULT_MAX		1024

/*
 * A flow of a client that a network agent serves (XNU: a nexus flow of a user space provider; also a browse or resolve flow).  The agent is told of it
 * (REQUEST_NEXUS or CLIENT_ASSERT) and may answer with assigned results, which the client reads behind its path result.
 */
#define	NECP_FLOWF_ALLOW_NEXUS	0x01
#define	NECP_FLOWF_USE_CLIENT	0x02
#define	NECP_FLOWF_BROWSE	0x04
#define	NECP_FLOWF_RESOLVE	0x08
#define	NECP_FLOWF_ON_BEHALF	0x40
#define	NECP_MAX_ASKED		64
struct necp_asked {
	LIST_ENTRY(necp_asked)	link;
	uint8_t			id[16], told[16], agent[16];	/* registration id; the id the agent was given; the agent */
	u_int			ifindex;
	uint16_t		flags;
	bool			assigned;
	uint8_t			*res;
	uint32_t		rlen;
};

struct necp_client {
	LIST_ENTRY(necp_client)	link;
	uint8_t			id[16];
	uint8_t			*params;
	uint32_t		plen;
	uint8_t			result[NECP_RESULT_MAX];
	uint32_t		rlen, delta;
	pid_t			pid;		/* who added it, for the policies */
	uid_t			uid, ruid;
	uint8_t			asserted[4][16];	/* agents that wait for an unassert */
	LIST_HEAD(, necp_asked)	asked;
	uint8_t			*group;			/* group members an agent assigned */
	uint32_t		glen;
	u_int			routed;			/* of the last result */
	uint32_t		policy, path_flags;
	bool			unread;		/* the program has not copied this result yet: the descriptor is readable */
};

/* one necp_open */
struct necp_fdata {
	LIST_ENTRY(necp_fdata)		link;
	LIST_HEAD(, necp_client)	clients;
	struct selinfo			si;
	struct vnet			*vnet;
};

/*
 * A flow (NECP_CLIENT_ACTION_ADD_FLOW): the kernel makes the registration id and, for every statistics request, maps a zeroed block of the caller's memory and gives its address back
 * (stats_addr).  Network.framework keeps the address (nw_path_flow_registration_get_stats_area) and reads and writes the counters there.  When the call did nothing, stats_addr stayed
 * what the caller had in its buffer (stack or heap garbage) and Networking wrote through it: random heap objects were overwritten (found 2026-12-18: objc_retain of a freed
 * object, "class" arguments that were heap pointers).
 */
#define	NECP_FLOW_MAX_STATS	4
#define	NECP_FLOW_HDR		36		/* uuid agent, uuid registration id, u16 flags, u16 stats request count */
#define	NECP_FLOW_STATS_REQ	24		/* u32 type, u32 version, u32 size, (pad), u64 address */
#define	NECP_STATS_MAX_SIZE	4096

struct necp_flow {
	LIST_ENTRY(necp_flow)	link;
	uint8_t			id[16];		/* registration id */
	pid_t			pid;
	uint64_t		addr[NECP_FLOW_MAX_STATS];
	uint32_t		size[NECP_FLOW_MAX_STATS];
};

static LIST_HEAD(, necp_flow) necp_flows = LIST_HEAD_INITIALIZER(necp_flows);
static LIST_HEAD(, necp_fdata) necp_fds = LIST_HEAD_INITIALIZER(necp_fds);
static struct mtx necp_mtx;
MTX_SYSINIT(darwin_necp, &necp_mtx, "darwin necp", MTX_DEF);
static int necp_nclients;

/* the TLV: u8 type, u32 length (packed), value */
static uint32_t
tlv_put(uint8_t *b, uint32_t off, uint8_t type, const void *val, uint32_t len)
{
	b[off] = type;
	memcpy(b + off + 1, &len, 4);
	if (len > 0)
		memcpy(b + off + 5, val, len);
	return (off + 5 + len);
}

/* what the parameters of a client ask of a path */
struct necp_want {
	struct sockaddr_storage	local, dst;		/* FreeBSD's form; ss_family 0: none */
	char			bound[IFNAMSIZ];
	uint8_t			type;			/* required functional type, 0: any */
	uint16_t		protocol;
	uint32_t		flags, traffic_class;
	uint8_t			need[4][16], prefer[4][16], avoid[4][16];	/* agents: required, preferred, prohibited */
	int			nneed, nprefer, navoid;
	struct necp_agent_type	need_type[4], avoid_type[4];
	int			nneed_type, navoid_type;
};

/* a sockaddr of XNU (length, family, port, address) in FreeBSD's form; nothing when it is not one */
static void
necp_sockaddr(const uint8_t *v, uint32_t l, struct sockaddr_storage *ss)
{
	if (l >= 16 && v[0] == 16 && v[1] == AF_INET) {
		struct sockaddr_in *s4 = (struct sockaddr_in *)ss;

		memset(ss, 0, sizeof(*ss));
		s4->sin_len = sizeof(*s4);
		s4->sin_family = AF_INET;
		memcpy(&s4->sin_port, v + 2, 2);
		memcpy(&s4->sin_addr, v + 4, 4);
	} else if (l >= 28 && v[0] == 28 && v[1] == NXNU_AF_INET6) {
		struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;
		uint32_t scope;

		memset(ss, 0, sizeof(*ss));
		s6->sin6_len = sizeof(*s6);
		s6->sin6_family = AF_INET6;
		memcpy(&s6->sin6_port, v + 2, 2);
		memcpy(&s6->sin6_addr, v + 8, 16);
		memcpy(&scope, v + 24, 4);
		if (IN6_IS_ADDR_LINKLOCAL(&s6->sin6_addr) && scope != 0)
			s6->sin6_addr.s6_addr16[1] = htons(scope);
	}
}

static void
necp_parse(const uint8_t *b, uint32_t blen, struct necp_want *w)
{
	uint32_t off = 0, l;

	memset(w, 0, sizeof(*w));
	while (off + 5 <= blen) {
		const uint8_t *v = b + off + 5;

		memcpy(&l, b + off + 1, 4);
		if (l > blen - off - 5)
			return;
		switch (b[off]) {
		case NECP_COND_LOCAL_ADDR:		/* struct necp_policy_condition_addr: prefix, sockaddr */
			if (l >= 29)
				necp_sockaddr(v + 1, l - 1, &w->local);
			break;
		case NECP_COND_REMOTE_ADDR:
			if (l >= 29)
				necp_sockaddr(v + 1, l - 1, &w->dst);
			break;
		case NECP_COND_BOUND_INTERFACE:		/* the length counts the NUL */
			if (l > 0 && l <= IFNAMSIZ)
				memcpy(w->bound, v, l - 1);
			break;
		case NECP_PARAM_REQUIRE_IF_TYPE:
			if (l >= 1)
				w->type = v[0];
			break;
		case NECP_COND_IP_PROTOCOL:
			if (l >= 1)
				w->protocol = v[0];
			break;
		case NECP_COND_TRAFFIC_CLASS:
			if (l >= 4)
				memcpy(&w->traffic_class, v, 4);
			break;
		case NECP_PARAM_FLAGS:
			if (l >= 4)
				memcpy(&w->flags, v, 4);
			break;
		case NECP_PARAM_REQUIRE_AGENT:
			if (l >= 16 && w->nneed < (int)nitems(w->need))
				memcpy(w->need[w->nneed++], v, 16);
			break;
		case NECP_PARAM_PREFER_AGENT:
			if (l >= 16 && w->nprefer < (int)nitems(w->prefer))
				memcpy(w->prefer[w->nprefer++], v, 16);
			break;
		case NECP_PARAM_PROHIBIT_AGENT:
			if (l >= 16 && w->navoid < (int)nitems(w->avoid))
				memcpy(w->avoid[w->navoid++], v, 16);
			break;
		case NECP_PARAM_REQUIRE_AGENT_TYPE:
			if (l >= sizeof(struct necp_agent_type) && w->nneed_type < (int)nitems(w->need_type))
				memcpy(&w->need_type[w->nneed_type++], v, sizeof(struct necp_agent_type));
			break;
		case NECP_PARAM_PROHIBIT_AGENT_TYPE:
			if (l >= sizeof(struct necp_agent_type) && w->navoid_type < (int)nitems(w->avoid_type))
				memcpy(&w->avoid_type[w->navoid_type++], v, sizeof(struct necp_agent_type));
			break;
		}
		off += 5 + l;
	}
}

static int
necp_if_type(const struct ifnet *ifp)
{
	if (ifp->if_flags & IFF_LOOPBACK)
		return (NECP_FT_LOOPBACK);
	return (strncmp(ifp->if_dname, "wlan", 4) == 0 ? NECP_FT_WIFI : NECP_FT_WIRED);
}

static bool
necp_if_up(const struct ifnet *ifp)
{
	return ((ifp->if_flags & IFF_UP) != 0 && ifp->if_link_state != LINK_STATE_DOWN);
}

static struct ifnet *
necp_loopback(void)
{
	struct ifnet *ifp;

	CK_STAILQ_FOREACH(ifp, &V_ifnet, if_link)
		if ((ifp->if_flags & IFF_LOOPBACK) != 0)
			return (ifp);
	return (NULL);
}

/* is dst inside a subnet of the interface?  exact: is it one of its addresses? */
static bool
necp_on_link(struct ifnet *ifp, const struct sockaddr *dst, bool exact)
{
	struct ifaddr *ifa;

	CK_STAILQ_FOREACH(ifa, &ifp->if_addrhead, ifa_link) {
		if (ifa->ifa_addr->sa_family != dst->sa_family || ifa->ifa_netmask == NULL)
			continue;
		if (dst->sa_family == AF_INET) {
			uint32_t a = ((const struct sockaddr_in *)ifa->ifa_addr)->sin_addr.s_addr, m = ((const struct sockaddr_in *)ifa->ifa_netmask)->sin_addr.s_addr;

			if (((a ^ ((const struct sockaddr_in *)dst)->sin_addr.s_addr) & (exact ? 0xffffffffu : m)) == 0)
				return (true);
		} else {
			const uint8_t *a = ((const struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr.s6_addr, *m = ((const struct sockaddr_in6 *)ifa->ifa_netmask)->sin6_addr.s6_addr;
			const uint8_t *d = ((const struct sockaddr_in6 *)dst)->sin6_addr.s6_addr;
			int i;

			for (i = 0; i < 16 && ((a[i] ^ d[i]) & (exact ? 0xff : m[i])) == 0; i++)
				;
			if (i == 16)
				return (true);
		}
	}
	return (false);
}

static bool
necp_is_loopback_addr(const struct sockaddr_storage *s)
{
	if (s->ss_family == AF_INET)
		return ((ntohl(((const struct sockaddr_in *)s)->sin_addr.s_addr) >> 24) == 127);
	return (s->ss_family == AF_INET6 && IN6_IS_ADDR_LOOPBACK(&((const struct sockaddr_in6 *)s)->sin6_addr));
}

/* what a lookup found: the interface, and what the route is like */
struct necp_way {
	struct ifnet		*ifp;
	bool			gateway, is_default;
};

/*
 * The route to dst, scoped to the interface scope when it is not 0: the unscoped route when it goes there, else the interface's own table of scoped routes, else a
 * subnet of the interface (XNU: rtalloc1_scoped).  In the net epoch.
 */
static struct necp_way
necp_route(const struct sockaddr *dst, u_int scope)
{
	struct necp_way way = { NULL, false, false };
	struct nhop_object *nh;
	struct ifnet *ifp;
	uint32_t fib;

	nh = rib_lookup(RT_DEFAULT_FIB, dst, NHR_NONE, 0);
	if (nh != NULL && (nh->nh_flags & (NHF_REJECT | NHF_BLACKHOLE)) != 0)
		nh = NULL;
	if (nh == NULL || (scope != 0 && nh->nh_ifp->if_index != scope)) {
		nh = NULL;
		if (scope == 0 || (ifp = ifnet_byindex(scope)) == NULL)
			return (way);
		if ((fib = nxnu_scope_fib_of(scope)) != 0)
			nh = rib_lookup(fib, dst, NHR_NONE, 0);
		if (nh == NULL || nh->nh_ifp != ifp) {
			if (necp_on_link(ifp, dst, false))
				way.ifp = ifp;
			return (way);
		}
	}
	way.ifp = nh->nh_ifp;
	way.gateway = (nh->nh_flags & NHF_GATEWAY) != 0;
	way.is_default = (nh->nh_flags & NHF_DEFAULT) != 0;
	return (way);
}

/* the default route of an address family through an interface; its gateway as an endpoint of XNU (28 bytes) */
static bool
necp_default_of(struct ifnet *ifp, int family, uint8_t gw[28], bool *has_gw)
{
	union { struct sockaddr sa; struct sockaddr_in s4; struct sockaddr_in6 s6; } any;
	struct nhop_object *nh;
	uint32_t fib;

	memset(&any, 0, sizeof(any));
	any.sa.sa_family = family;
	any.sa.sa_len = family == AF_INET ? sizeof(any.s4) : sizeof(any.s6);
	nh = rib_lookup(RT_DEFAULT_FIB, &any.sa, NHR_NONE, 0);
	if ((nh == NULL || nh->nh_ifp != ifp) && (fib = nxnu_scope_fib_of(ifp->if_index)) != 0)
		nh = rib_lookup(fib, &any.sa, NHR_NONE, 0);
	if (nh == NULL || nh->nh_ifp != ifp || (nh->nh_flags & (NHF_REJECT | NHF_BLACKHOLE)) != 0)
		return (false);
	*has_gw = false;
	memset(gw, 0, 28);
	if ((nh->nh_flags & NHF_GATEWAY) != 0 && nh->gw_sa.sa_family == AF_INET) {
		gw[0] = 16; gw[1] = AF_INET;
		memcpy(gw + 4, &nh->gw4_sa.sin_addr, 4);
		*has_gw = true;
	} else if ((nh->nh_flags & NHF_GATEWAY) != 0 && nh->gw_sa.sa_family == AF_INET6) {
		struct in6_addr a = nh->gw6_sa.sin6_addr;
		uint32_t zone = 0;

		if (IN6_IS_ADDR_LINKLOCAL(&a)) {
			zone = ifp->if_index;
			a.s6_addr16[1] = 0;
		}
		gw[0] = 28; gw[1] = NXNU_AF_INET6;
		memcpy(gw + 8, &a, 16);
		memcpy(gw + 24, &zone, 4);
		*has_gw = true;
	}
	return (true);
}

/* may an agent be named in the result of this client? (necp_netagent_applies_to_client) */
static bool
necp_agent_applies(const uint8_t *uuid, const struct necp_want *w, uint32_t *generation)
{
	struct necp_agent_type t;
	uint32_t flags;
	int i;

	if (!necp_agent_lookup(uuid, &t, &flags, generation))
		return (false);
	if ((flags & NECP_AF_NEXUS) != 0) {		/* a provider of the kind the client asks for */
		if (((w->flags & NECP_PARAM_FLAG_CUSTOM_ETHER) != 0 && (flags & NECP_AF_CUSTOM_ETHER) == 0) ||
		    ((w->flags & NECP_PARAM_FLAG_CUSTOM_IP) != 0 && (flags & NECP_AF_CUSTOM_IP) == 0) ||
		    ((w->flags & NECP_PARAM_FLAG_INTERPOSE) != 0 && (flags & NECP_AF_INTERPOSE) == 0) ||
		    ((w->flags & (NECP_PARAM_FLAG_CUSTOM_ETHER | NECP_PARAM_FLAG_CUSTOM_IP | NECP_PARAM_FLAG_INTERPOSE)) == 0 &&
		    (flags & NECP_AF_NEXUS_PROVIDER) == 0))
			return (false);
	}
	for (i = 0; i < w->navoid; i++)
		if (memcmp(w->avoid[i], uuid, 16) == 0)
			return (false);
	for (i = 0; i < w->navoid_type; i++)
		if (strncmp(w->avoid_type[i].domain, t.domain, 32) == 0 && strncmp(w->avoid_type[i].type, t.type, 32) == 0)
			return (false);
	if ((flags & 0x20) == 0)			/* NETAGENT_FLAG_SPECIFIC_USE_ONLY */
		return (true);
	for (i = 0; i < w->nneed; i++)
		if (memcmp(w->need[i], uuid, 16) == 0)
			return (true);
	for (i = 0; i < w->nprefer; i++)
		if (memcmp(w->prefer[i], uuid, 16) == 0)
			return (true);
	return (false);
}

/* the interface that a required type asks for: the one of the default route first, then any; 0: none */
static u_int
necp_find_interface(const struct necp_want *w)
{
	union { struct sockaddr sa; struct sockaddr_in s4; } any = { .s4 = { .sin_len = sizeof(any.s4), .sin_family = AF_INET } };
	struct nhop_object *nh;
	struct ifnet *ifp;

	nh = rib_lookup(RT_DEFAULT_FIB, &any.sa, NHR_NONE, 0);
	if (nh != NULL && necp_if_up(nh->nh_ifp) && necp_if_type(nh->nh_ifp) == w->type)
		return (nh->nh_ifp->if_index);
	CK_STAILQ_FOREACH(ifp, &V_ifnet, if_link)
		if (necp_if_up(ifp) && necp_if_type(ifp) == w->type)
			return (ifp->if_index);
	return (0);
}

/* what is known about a path besides the aggregate result */
struct necp_path {
	uint32_t	flags, mtu;
	uint8_t		gw4[28], gw6[28];
	bool		has_gw4, has_gw6, routed_by_table;
	u_int		required;	/* the interface the client is tied to */
	bool		no_interface;	/* a required interface does not exist */
};

/*
 * The evaluation of XNU (necp_find_matching_interface_index, necp_application_find_policy_match_internal): which interface, which policies, which flags.  The current
 * vnet is set.
 */
static void
necp_evaluate(const struct necp_want *w, struct necp_info *info, struct necp_aggregate *a, struct necp_path *p)
{
	struct epoch_tracker et;
	struct ifnet *ifp, *lo;
	struct sockaddr_storage dst;
	struct necp_way way = { NULL, false, false };
	u_int output;
	bool have_dst;
	int i;

	memset(a, 0, sizeof(*a));
	memset(p, 0, sizeof(*p));
	NET_EPOCH_ENTER(et);
	lo = necp_loopback();
	if (w->bound[0] != '\0') {
		CK_STAILQ_FOREACH(ifp, &V_ifnet, if_link)
			if (strcmp(ifp->if_xname, w->bound) == 0)
				p->required = ifp->if_index;
	}
	if (p->required == 0 && w->type != 0 && (p->required = necp_find_interface(w)) == 0) {
		p->no_interface = true;
		goto out;
	}
	info->tlv = info->tlvlen == 0 ? NULL : info->tlv;
	info->local = w->local;
	info->remote = w->dst;
	info->bound = p->required;
	info->protocol = w->protocol;
	info->traffic_class = w->traffic_class;
	info->client_flags = w->flags;
	if (w->dst.ss_family != 0) {
		CK_STAILQ_FOREACH(ifp, &V_ifnet, if_link)
			if ((ifp->if_flags & IFF_LOOPBACK) == 0 && necp_on_link(ifp, (const struct sockaddr *)&w->dst, false))
				info->on_link = true;
	}
	if (lo != NULL && (necp_is_loopback_addr(&w->local) || necp_is_loopback_addr(&w->dst) || p->required == lo->if_index)) {
		a->result = NECP_RESULT_PASS;		/* net.necp.pass_loopback = 1: all loopback traffic */
		a->routed = lo->if_index;
		p->flags |= RF_IS_LOCAL | RF_IS_DIRECT;
		goto out;
	}
	necp_policy_match(info, a);
	output = p->required;
	if (a->result == NECP_RESULT_SOCKET_SCOPED || a->result == NECP_RESULT_IP_TUNNEL)
		output = a->param;
	/* no remote address: is there a default route, IPv4 else IPv6? */
	dst = w->dst;
	have_dst = dst.ss_family != 0;
	if (!have_dst) {
		memset(&dst, 0, sizeof(dst));
		dst.ss_family = AF_INET;
		dst.ss_len = sizeof(struct sockaddr_in);
	}
	way = necp_route((const struct sockaddr *)&dst, output);
	if (a->result == NECP_RESULT_SCOPED_DIRECT) {
		a->result = way.ifp != NULL ? NECP_RESULT_SOCKET_SCOPED : NECP_RESULT_DROP;
		a->param = way.ifp != NULL ? way.ifp->if_index : 0;
	}
	if (way.ifp == NULL && !have_dst) {
		memset(&dst, 0, sizeof(dst));
		dst.ss_family = AF_INET6;
		dst.ss_len = sizeof(struct sockaddr_in6);
		way = necp_route((const struct sockaddr *)&dst, output);
	}
	if (way.ifp != NULL && !necp_if_up(way.ifp))
		way.ifp = NULL;
	if (way.ifp == NULL)
		goto out;
	/* FreeBSD routes this system's own addresses over lo0; XNU keeps the interface that has the address */
	if (have_dst && (way.ifp->if_flags & IFF_LOOPBACK) != 0 && !necp_is_loopback_addr(&w->dst)) {
		CK_STAILQ_FOREACH(ifp, &V_ifnet, if_link)
			if ((ifp->if_flags & IFF_LOOPBACK) == 0 && necp_if_up(ifp) && necp_on_link(ifp, (const struct sockaddr *)&w->dst, true)) {
				way.ifp = ifp;
				way.gateway = way.is_default = false;
				break;
			}
	}
	a->routed = way.ifp->if_index;
	if (w->local.ss_family != 0 && (way.ifp->if_flags & IFF_LOOPBACK) == 0 && !necp_on_link(way.ifp, (const struct sockaddr *)&w->local, true)) {
		a->routed = 0;				/* the local address is not on the routed interface */
		goto out;
	}
	p->routed_by_table = true;
	p->mtu = way.ifp->if_mtu;
	{
		bool local = have_dst && (necp_on_link(way.ifp, (const struct sockaddr *)&w->dst, true) ||
		    (lo != NULL && necp_on_link(lo, (const struct sockaddr *)&w->dst, true)) || (way.ifp->if_flags & IFF_LOOPBACK) != 0);

		if (local)
			p->flags |= RF_IS_LOCAL | RF_IS_DIRECT;
		else if (way.is_default)
			p->flags |= RF_IS_GLOBAL;
		else if (!way.gateway && (way.ifp->if_flags & IFF_POINTOPOINT) == 0)
			p->flags |= RF_IS_DIRECT;
	}
	{
		bool gw;
		uint8_t b[28];

		if (necp_default_of(way.ifp, AF_INET, b, &gw)) {
			p->flags |= RF_HAS_IPV4;
			if (gw) {
				memcpy(p->gw4, b, 28);
				p->has_gw4 = true;
			}
		}
		if (necp_default_of(way.ifp, AF_INET6, b, &gw)) {
			p->flags |= RF_HAS_IPV6;
			if (gw && !(have_dst && w->dst.ss_family == AF_INET)) {
				memcpy(p->gw6, b, 28);
				p->has_gw6 = true;
			}
		}
		if (have_dst && w->dst.ss_family == AF_INET6)
			p->has_gw4 = false;
	}
out:
	NET_EPOCH_EXIT(et);
	/* required agents must be among those of the policies */
	for (i = 0; i < w->nneed; i++) {
		int k;

		for (k = 0; k < NECP_MAX_NETAGENTS; k++)
			if (memcmp(a->agents[k], w->need[i], 16) == 0 && (a->agent_flags[k] & NECP_AGENT_USE_REMOVE) == 0)
				break;
		if (k == NECP_MAX_NETAGENTS)
			a->routed = 0;
	}
	for (i = 0; i < w->nneed_type; i++) {
		int k;

		for (k = 0; k < NECP_MAX_NETAGENTS; k++) {
			struct necp_agent_type t;

			if ((a->agent_flags[k] & NECP_AGENT_USE_REMOVE) == 0 && necp_agent_lookup(a->agents[k], &t, NULL, NULL) &&
			    strncmp(t.domain, w->need_type[i].domain, 32) == 0 && strncmp(t.type, w->need_type[i].type, 32) == 0)
				break;
		}
		if (k == NECP_MAX_NETAGENTS)
			a->routed = 0;
	}
	/* a client tied to the interface that the route takes: scoped */
	if ((a->result == NECP_RESULT_NONE || a->result == NECP_RESULT_PASS) && a->routed != 0 && p->required == a->routed) {
		a->result = NECP_RESULT_SOCKET_SCOPED;
		a->param = a->routed;
	}
}

static uint32_t
necp_put_agent(uint8_t *b, uint32_t off, const uint8_t *uuid, const struct necp_want *w)
{
	uint8_t v[20];
	uint32_t gen;

	if (off + 5 + sizeof(v) > NECP_RESULT_MAX - 64 || !necp_agent_applies(uuid, w, &gen))
		return (off);
	memcpy(v, &gen, 4);
	memcpy(v + 4, uuid, 16);
	return (tlv_put(b, off, R_NETAGENT, v, sizeof(v)));
}

/* the result of a client: what the kernel tells about the path; *delta: where the seconds since the interface came up are (they are no news) */
static uint32_t
necp_build_result(struct necp_client *c, uint8_t *b, uint32_t *delta)
{
	struct necp_want w;
	struct necp_info info = { .tlv = c->params, .tlvlen = c->plen, .pid = c->pid, .uid = c->uid, .ruid = c->ruid, .has_client = true };
	struct necp_aggregate *a = malloc(sizeof(*a), M_DARWIN_NECP, M_NOWAIT);
	struct necp_path p;
	struct epoch_tracker et;
	struct ifnet *ifp;
	uint32_t off = 0, flags, v;
	int k;

	*delta = 0;
	if (a == NULL)
		return (0);
	necp_parse(c->params, c->plen, &w);
	necp_evaluate(&w, &info, a, &p);
	flags = p.flags;
	c->routed = a->routed;
	c->policy = a->result;
	c->path_flags = p.flags;
	if (a->routed != 0 || ((w.flags & NECP_PARAM_FLAG_LISTENER) != 0 && a->result != NECP_RESULT_DROP && !p.no_interface))
		flags |= RF_SATISFIED;
	off = tlv_put(b, off, R_FLAGS, &flags, 4);
	off = tlv_put(b, off, R_CLIENT_ID, c->id, 16);
	off = tlv_put(b, off, R_POLICY_RESULT, &a->result, 4);
	if (a->param != 0)
		off = tlv_put(b, off, R_POLICY_PARAM, &a->param, 4);
	if (a->filter != 0)
		off = tlv_put(b, off, R_FILTER_UNIT, &a->filter, 4);
	if (a->routed != 0) {
		v = a->routed;
		off = tlv_put(b, off, R_INTERFACE_INDEX, &v, 4);
		if (p.routed_by_table) {
			uint8_t lqm = 100;

			off = tlv_put(b, off, R_MTU, &p.mtu, 4);
			off = tlv_put(b, off, R_LINK_QUALITY, &lqm, 1);
		}
	}
	if (p.has_gw4)
		off = tlv_put(b, off, R_GATEWAY, p.gw4, 28);
	if (p.has_gw6)
		off = tlv_put(b, off, R_GATEWAY, p.gw6, 28);
	for (k = 0; k < NECP_MAX_NETAGENTS; k++)
		if ((a->agent_flags[k] & NECP_AGENT_USE_REMOVE) == 0)
			off = necp_put_agent(b, off, a->agents[k], &w);
	if (a->routed != 0) {
		uint32_t ifr[2] = { 1, a->routed };		/* generation, index */
		uint8_t (*ids)[16] = malloc(16 * NECP_MAX_NETAGENTS, M_DARWIN_NECP, M_NOWAIT);
		int n = 0;

		off = tlv_put(b, off, R_INTERFACE, ifr, 8);
		NET_EPOCH_ENTER(et);
		if ((ifp = ifnet_byindex(a->routed)) != NULL) {
			v = (uint32_t)(time_uptime - ifp->if_lastchange.tv_sec);
			*delta = off + 5;
			off = tlv_put(b, off, R_INTERFACE_DELTA, &v, 4);
		}
		NET_EPOCH_EXIT(et);
		if (ids != NULL)
			n = necp_agent_interface(a->routed, ids, NECP_MAX_NETAGENTS);
		for (k = 0; k < n; k++)
			off = necp_put_agent(b, off, ids[k], &w);
		/* the interface option of the first nexus provider of the interface (a client of one flow): index, generation, agent */
		for (k = 0; k < n && (w.flags & NECP_PARAM_FLAG_BROWSE) == 0 && off + 5 + 24 <= NECP_RESULT_MAX; k++) {
			struct { uint32_t index, gen; uint8_t agent[16]; } o = { a->routed, 1 };
			uint32_t af, gen;

			if (!necp_agent_applies(ids[k], &w, &gen) || !necp_agent_lookup(ids[k], NULL, &af, NULL) || (af & NECP_AF_NEXUS) == 0 ||
			    ((w.flags & NECP_PARAM_FLAG_LISTENER) != 0 && (af & NECP_AF_NEXUS_LISTENER) == 0))
				continue;
			memcpy(o.agent, ids[k], 16);
			off = tlv_put(b, off, R_INTERFACE_OPTION, &o, sizeof(o));
			break;
		}
		free(ids, M_DARWIN_NECP);
	}
	free(a, M_DARWIN_NECP);
	return (off);
}

/* build the result again; true when it is another one than before (necp_mtx held, curvnet set) */
static bool
necp_refresh(struct necp_client *c)
{
	uint8_t *b = malloc(NECP_RESULT_MAX, M_DARWIN_NECP, M_NOWAIT | M_ZERO);
	uint32_t len, delta;
	bool news;

	if (b == NULL)
		return (false);
	len = necp_build_result(c, b, &delta);
	news = len != c->rlen;
	if (!news && delta != 0 && delta == c->delta)
		news = memcmp(b, c->result, delta) != 0 || memcmp(b + delta + 4, c->result + delta + 4, len - delta - 4) != 0;
	else if (!news)
		news = memcmp(b, c->result, len) != 0;
	memcpy(c->result, b, len);
	c->rlen = len;
	c->delta = delta;
	if (news)
		c->unread = true;
	free(b, M_DARWIN_NECP);
	return (news);
}

/*
 * necp_match_policy (460)(parameters, size, struct necp_aggregate_result *): what the policies would say to these parameters (NetworkExtension asks before it acts).
 */
static int
darwin_necp_match_policy(struct thread *td, struct darwin_args *uap)
{
	struct necp_info info = { .pid = td->td_proc->p_pid, .uid = td->td_ucred->cr_uid, .ruid = td->td_ucred->cr_ruid };
	struct necp_aggregate *a;
	struct necp_want w;
	struct necp_path p;
	size_t len = (size_t)uap->a[1];
	uint8_t *b;
	int error;

	if (uap->a[0] == 0 || len == 0 || len > NECP_MAX_PARAMS || uap->a[2] == 0)
		return (EINVAL);
	b = malloc(len, M_DARWIN_NECP, M_WAITOK);
	if ((error = copyin((void *)(uintptr_t)uap->a[0], b, len)) != 0) {
		free(b, M_DARWIN_NECP);
		return (error);
	}
	a = malloc(sizeof(*a), M_DARWIN_NECP, M_WAITOK);
	necp_parse(b, len, &w);
	info.tlv = b;
	info.tlvlen = len;
	CURVNET_SET(TD_TO_VNET(td));
	necp_evaluate(&w, &info, a, &p);
	CURVNET_RESTORE();
	error = copyout(a, (void *)(uintptr_t)uap->a[2], sizeof(*a));
	free(a, M_DARWIN_NECP);
	free(b, M_DARWIN_NECP);
	return (error);
}

/*
 * A Darwin program connects (or sends to an address): the applied policies may drop the traffic (EHOSTUNREACH, as XNU) or scope the socket to an interface.
 * Loopback passes (net.necp.pass_loopback).
 */
int
darwin_necp_socket_check(struct thread *td, int fd, const struct sockaddr *to)
{
	struct necp_info info = { .pid = td->td_proc->p_pid, .uid = td->td_ucred->cr_uid, .ruid = td->td_ucred->cr_ruid, .socket = true };
	struct necp_aggregate *a;
	struct epoch_tracker et;
	struct ifnet *ifp;
	cap_rights_t rights;
	struct file *fp;
	u_int bound = 0;
	int error = 0;

	if (darwin_necp_npolicies == 0 || (to->sa_family != AF_INET && to->sa_family != AF_INET6) || to->sa_len > sizeof(info.remote))
		return (0);
	if (fget(td, fd, cap_rights_init_one(&rights, CAP_READ), &fp) != 0)
		return (0);
	if (fp->f_type != DTYPE_SOCKET) {
		fdrop(fp, td);
		return (0);
	}
	info.protocol = ((struct socket *)fp->f_data)->so_proto->pr_protocol;
	fdrop(fp, td);
	memcpy(&info.remote, to, to->sa_len);
	if (necp_is_loopback_addr(&info.remote))
		return (0);
	(void)nxnu_scope_bound(td, fd, &bound);
	info.bound = bound;
	a = malloc(sizeof(*a), M_DARWIN_NECP, M_WAITOK | M_ZERO);
	CURVNET_SET(TD_TO_VNET(td));
	NET_EPOCH_ENTER(et);
	CK_STAILQ_FOREACH(ifp, &V_ifnet, if_link)
		if ((ifp->if_flags & IFF_LOOPBACK) == 0 && necp_on_link(ifp, to, false))
			info.on_link = true;
	NET_EPOCH_EXIT(et);
	necp_policy_match(&info, a);
	CURVNET_RESTORE();
	if (a->result == NECP_RESULT_DROP)
		error = EHOSTUNREACH;
	else if ((a->result == NECP_RESULT_SOCKET_SCOPED || a->result == NECP_RESULT_IP_TUNNEL) && a->param != 0)
		error = nxnu_scope_bind(td, fd, a->param);
	free(a, M_DARWIN_NECP);
	return (error);
}

static void
necp_wake(struct necp_fdata *d)
{
	selwakeup(&d->si);
	KNOTE_LOCKED(&d->si.si_note, 0);
}

/* routes, addresses or links changed (net_xnu_scope.c, on a task) */
void
darwin_necp_path_update(void)
{
	struct necp_fdata *d;
	struct necp_client *c;

	mtx_lock(&necp_mtx);
	LIST_FOREACH(d, &necp_fds, link) {
		bool changed = false;

		CURVNET_SET(d->vnet);
		LIST_FOREACH(c, &d->clients, link)
			if (necp_refresh(c))
				changed = true;
		CURVNET_RESTORE();
		if (changed)
			necp_wake(d);
	}
	mtx_unlock(&necp_mtx);
}

/* ---- the descriptor ---- */

static bool
necp_unread(const struct necp_fdata *d)
{
	const struct necp_client *c;

	LIST_FOREACH(c, &d->clients, link)
		if (c->unread)
			return (true);
	return (false);
}

static int
necp_fo_poll(struct file *fp, int events, struct ucred *cred __unused, struct thread *td)
{
	struct necp_fdata *d = fp->f_data;
	int revents = 0;

	mtx_lock(&necp_mtx);
	if ((events & (POLLIN | POLLRDNORM)) != 0) {
		if (necp_unread(d))
			revents = events & (POLLIN | POLLRDNORM);
		else
			selrecord(td, &d->si);
	}
	mtx_unlock(&necp_mtx);
	return (revents);
}

static void
necp_kqdetach(struct knote *kn)
{
	struct necp_fdata *d = kn->kn_hook;

	knlist_remove(&d->si.si_note, kn, 0);
}

static int
necp_kqread(struct knote *kn, long hint __unused)
{
	return (necp_unread(kn->kn_hook));		/* the knlist's lock is necp_mtx */
}

static const struct filterops necp_read_filtops = {
	.f_isfd = 1,
	.f_detach = necp_kqdetach,
	.f_event = necp_kqread,
};

static int
necp_fo_kqfilter(struct file *fp, struct knote *kn)
{
	struct necp_fdata *d = fp->f_data;

	if (kn->kn_filter != EVFILT_READ)
		return (EINVAL);
	kn->kn_fop = &necp_read_filtops;
	kn->kn_hook = d;
	knlist_add(&d->si.si_note, kn, 0);
	return (0);
}

static struct necp_client *necp_find(struct necp_fdata *d, const uint8_t *id);

/* the agent hears that a flow goes (necp_mtx held, or the client is not listed any more) */
static void
necp_asked_drop(struct necp_asked *q)
{
	if ((q->flags & NECP_FLOWF_ALLOW_NEXUS) != 0)
		(void)necp_agent_message(q->agent, q->told, 12, NULL, 0);	/* CLOSE_NEXUS */
	else
		(void)necp_agent_message(q->agent, q->told, 15, NULL, 0);	/* CLIENT_UNASSERT */
	free(q->res, M_DARWIN_NECP);
	free(q, M_DARWIN_NECP);
}

/*
 * A flow for a network agent (necp_mtx held): a nexus flow needs the agent in the client's interface option, a browse or resolve flow only the agent.  id: the
 * flow's registration id.  The agent is told of it.
 */
static int
necp_ask_agent(struct necp_client *c, const uint8_t *agent, const uint8_t *id, const uint8_t *told, uint16_t flags)
{
	bool nexus = (flags & NECP_FLOWF_ALLOW_NEXUS) != 0;
	struct necp_asked *q, *o;
	uint32_t af, off = 0, n = 0, l;
	u_int ifindex = c->routed;
	int error;

	if (!necp_agent_lookup(agent, NULL, &af, NULL))
		return (nexus ? EINVAL : ENOENT);
	if (nexus) {
		bool offered = false;

		while (off + 5 <= c->rlen) {
			memcpy(&l, c->result + off + 1, 4);
			if (c->result[off] == R_INTERFACE_OPTION && l == 24 && memcmp(c->result + off + 5 + 8, agent, 16) == 0)
				offered = true;
			off += 5 + l;
		}
		if (!offered || (af & NECP_AF_NEXUS) == 0 || (af & NECP_AF_ACTIVE) == 0)
			return (EINVAL);
	}
	LIST_FOREACH(o, &c->asked, link)
		n++;
	if (n >= NECP_MAX_ASKED || (q = malloc(sizeof(*q), M_DARWIN_NECP, M_NOWAIT | M_ZERO)) == NULL)
		return (ENOMEM);
	memcpy(q->id, id, 16);
	memcpy(q->told, told, 16);
	memcpy(q->agent, agent, 16);
	q->ifindex = ifindex;
	q->flags = flags;
	LIST_INSERT_HEAD(&c->asked, q, link);		/* before the message: the answer may come at once */
	if ((error = necp_agent_message(agent, told, nexus ? 10 : 14, NULL, 0)) != 0) {
		LIST_REMOVE(q, link);
		free(q, M_DARWIN_NECP);
	}
	return (error);
}

/* the bytes of the group members and the flows behind a result; with b they are written there.  only: the one flow with this registration id */
static uint32_t
necp_extra(const struct necp_client *c, const struct necp_asked *only, uint8_t *b)
{
	const struct necp_asked *q;
	uint32_t n = 0, off, v;

	if (only == NULL && c->glen > 0) {
		if (b != NULL)
			memcpy(b, c->group, c->glen);
		n = c->glen;
	}
	LIST_FOREACH(q, &c->asked, link) {
		struct { uint32_t gen; uint8_t uuid[16]; } ag;
		uint32_t ifr[2] = { 0, q->ifindex }, inner = 21 + 9 + 13 + 25 + q->rlen;

		if (!q->assigned || (only != NULL && q != only))
			continue;
		if (b == NULL) {
			n += 5 + inner;
			continue;
		}
		off = n;
		b[off] = 11;				/* NECP_CLIENT_RESULT_FLOW */
		memcpy(b + off + 1, &inner, 4);
		off = tlv_put(b, off + 5, 16, q->id, 16);	/* FLOW_ID */
		v = 0x40;				/* FLOW_ASSIGNED, FLOW_VIABLE and the path's flags */
		if (c->routed != 0 && c->policy != NECP_RESULT_DROP)
			v |= 0x80;
		v |= c->path_flags;
		off = tlv_put(b, off, R_FLAGS, &v, 4);
		off = tlv_put(b, off, R_INTERFACE, ifr, 8);
		if (!necp_agent_lookup(q->agent, NULL, NULL, &ag.gen))
			ag.gen = 0;
		memcpy(ag.uuid, q->agent, 16);
		off = tlv_put(b, off, R_NETAGENT, &ag, sizeof(ag));
		memcpy(b + off, q->res, q->rlen);
		n = off + q->rlen;
	}
	return (n);
}

/* ASSIGN_NEXUS of an agent: the results of the flow (or client) it was told of.  data is copied. */
int
necp_assign_result(const uint8_t *agent, const uint8_t *id, const uint8_t *data, uint32_t len)
{
	struct necp_fdata *d;
	struct necp_client *c;
	struct necp_asked *q;
	uint8_t *copy = NULL;
	int error = ENOENT;

	if (len > 0) {
		copy = malloc(len, M_DARWIN_NECP, M_WAITOK);
		memcpy(copy, data, len);
	}
	mtx_lock(&necp_mtx);
	LIST_FOREACH(d, &necp_fds, link)
		LIST_FOREACH(c, &d->clients, link)
			LIST_FOREACH(q, &c->asked, link)
				if (error != 0 && memcmp(q->told, id, 16) == 0 && memcmp(q->agent, agent, 16) == 0) {
					free(q->res, M_DARWIN_NECP);
					q->res = copy;
					q->rlen = len;
					q->assigned = true;
					c->unread = true;
					necp_wake(d);
					error = 0;
				}
	mtx_unlock(&necp_mtx);
	if (error != 0)
		free(copy, M_DARWIN_NECP);
	return (error);
}

/* ASSIGN_GROUP_MEMBERS: the members a client reads behind its result */
int
necp_assign_group(const uint8_t *id, const uint8_t *data, uint32_t len)
{
	struct necp_fdata *d;
	struct necp_client *c;
	uint8_t *copy = NULL;
	int error = ENOENT;

	if (len > 0) {
		copy = malloc(len, M_DARWIN_NECP, M_WAITOK);
		memcpy(copy, data, len);
	}
	mtx_lock(&necp_mtx);
	LIST_FOREACH(d, &necp_fds, link)
		LIST_FOREACH(c, &d->clients, link)
			if (error != 0 && memcmp(c->id, id, 16) == 0) {
				free(c->group, M_DARWIN_NECP);
				c->group = copy;
				c->glen = len;
				c->unread = true;
				necp_wake(d);
				error = 0;
			}
	mtx_unlock(&necp_mtx);
	if (error != 0)
		free(copy, M_DARWIN_NECP);
	return (error);
}

static void
necp_client_free(struct necp_client *c)
{
	struct necp_asked *q;
	static const uint8_t none[16];
	int i;

	for (i = 0; i < (int)nitems(c->asserted); i++)		/* an agent hears that the client that asserted it is gone */
		if (memcmp(c->asserted[i], none, 16) != 0)
			(void)necp_agent_message(c->asserted[i], c->id, 15, NULL, 0);
	while ((q = LIST_FIRST(&c->asked)) != NULL) {
		LIST_REMOVE(q, link);
		necp_asked_drop(q);
	}
	free(c->group, M_DARWIN_NECP);
	free(c->params, M_DARWIN_NECP);
	free(c, M_DARWIN_NECP);
}

static int
necp_fo_close(struct file *fp, struct thread *td __unused)
{
	struct necp_fdata *d = fp->f_data;
	struct necp_client *c;

	mtx_lock(&necp_mtx);
	LIST_REMOVE(d, link);
	mtx_unlock(&necp_mtx);
	while ((c = LIST_FIRST(&d->clients)) != NULL) {
		LIST_REMOVE(c, link);
		atomic_subtract_int(&necp_nclients, 1);
		necp_client_free(c);
	}
	seldrain(&d->si);
	knlist_clear(&d->si.si_note, 0);
	knlist_destroy(&d->si.si_note);
	free(d, M_DARWIN_NECP);
	fp->f_ops = &badfileops;
	return (0);
}

static int
necp_fo_stat(struct file *fp __unused, struct stat *sb, struct ucred *cred __unused)
{
	memset(sb, 0, sizeof(*sb));
	sb->st_mode = S_IFCHR | 0600;
	return (0);
}

static int
necp_fo_fill_kinfo(struct file *fp __unused, struct kinfo_file *kif, struct filedesc *fdp __unused)
{
	kif->kf_type = KF_TYPE_UNKNOWN;
	return (0);
}

static struct fileops necp_fileops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = invfo_ioctl,
	.fo_poll = necp_fo_poll,
	.fo_kqfilter = necp_fo_kqfilter,
	.fo_stat = necp_fo_stat,
	.fo_close = necp_fo_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = necp_fo_fill_kinfo,
};

/* necp_open(flags): a descriptor that holds the clients */
static int
darwin_necp_open(struct thread *td, struct darwin_args *uap __unused)
{
	struct necp_fdata *d;
	struct file *fp;
	int error, fd;

	if ((error = falloc(td, &fp, &fd, O_CLOEXEC)) != 0)
		return (error);
	d = malloc(sizeof(*d), M_DARWIN_NECP, M_WAITOK | M_ZERO);
	LIST_INIT(&d->clients);
	d->vnet = TD_TO_VNET(td);
	knlist_init_mtx(&d->si.si_note, &necp_mtx);
	mtx_lock(&necp_mtx);
	LIST_INSERT_HEAD(&necp_fds, d, link);
	mtx_unlock(&necp_mtx);
	finit(fp, FREAD | FWRITE, DTYPE_NONE, d, &necp_fileops);
	fdrop(fp, td);
	td->td_retval[0] = fd;
	if (darwin_necp_trace)
		printf("darwinator: %s[%d]: necp_open(%#lx) -> fd %d\n", td->td_proc->p_comm, td->td_proc->p_pid, (u_long)uap->a[0], fd);
	return (0);
}

/* the blocks of a flow go back to the system (the caller's address space) */
static void
necp_flow_unmap(struct proc *p, struct necp_flow *f)
{
	u_int i;

	for (i = 0; i < NECP_FLOW_MAX_STATS; i++)
		if (f->addr[i] != 0)
			vm_map_remove(&p->p_vmspace->vm_map, (vm_offset_t)f->addr[i], (vm_offset_t)(f->addr[i] + round_page(f->size[i])));
}

/*
 * ADD_FLOW, input and output: struct necp_client_add_flow { uuid agent_uuid; uuid registration_id; u16 flags; u16 stats_request_count; struct { u32 type; u32 version; u32 size; u64 stats_addr } [count] }
 * (packed outside, the requests are 24 bytes each).  The registration id is made here; every request gets a zeroed block of the caller's memory with the statistics header (type, version)
 * and its address in stats_addr.
 */
static int
necp_add_flow(struct thread *td, struct necp_fdata *d, const uint8_t *client, uint64_t baddr, uint32_t bsize)
{
	struct necp_flow *f;
	uint8_t *b;
	uint16_t count;
	uint32_t i, nflows = 0;
	uint16_t aflags;
	uint8_t behalf[16];
	int error = 0;

	if (bsize < NECP_FLOW_HDR || bsize > NECP_FLOW_HDR + NECP_FLOW_MAX_STATS * NECP_FLOW_STATS_REQ + 256)
		return (EINVAL);
	b = malloc(bsize, M_DARWIN_NECP, M_WAITOK | M_ZERO);
	if ((error = copyin((void *)(uintptr_t)baddr, b, bsize)) != 0)
		goto out;
	memcpy(&count, b + 34, 2);
	if (count > NECP_FLOW_MAX_STATS || NECP_FLOW_HDR + (uint32_t)count * NECP_FLOW_STATS_REQ > bsize) {
		error = EINVAL;
		goto out;
	}
	f = malloc(sizeof(*f), M_DARWIN_NECP, M_WAITOK | M_ZERO);
	f->pid = td->td_proc->p_pid;
	arc4rand(f->id, 16, 0);
	f->id[6] = (f->id[6] & 0x0f) | 0x40; f->id[8] = (f->id[8] & 0x3f) | 0x80;
	memcpy(&aflags, b + 32, 2);
	memcpy(behalf, b + 16, 16);			/* on behalf of a client: the id the agent is told */
	memcpy(b + 16, f->id, 16);
	for (i = 0; i < count && error == 0; i++) {
		uint8_t *r = b + NECP_FLOW_HDR + i * NECP_FLOW_STATS_REQ;
		uint32_t type, ver, size;
		struct mmap_req mr = { 0 };
		uint64_t addr;
		uint32_t hdr[4] = { 0 };

		memcpy(&type, r, 4); memcpy(&ver, r + 4, 4); memcpy(&size, r + 8, 4);
		if (size < 16 || size > NECP_STATS_MAX_SIZE) {
			error = EINVAL;
			break;
		}
		mr.mr_hint = 0;
		mr.mr_len = round_page(size);
		mr.mr_prot = PROT_READ | PROT_WRITE;
		mr.mr_flags = MAP_ANON | MAP_PRIVATE;
		mr.mr_fd = -1;
		if ((error = kern_mmap(td, &mr)) != 0)
			break;
		addr = (uint64_t)td->td_retval[0];
		f->addr[i] = addr;
		f->size[i] = size;
		hdr[0] = type; hdr[1] = ver;
		if ((error = copyout(hdr, (void *)(uintptr_t)addr, sizeof(hdr))) != 0)
			break;
		memcpy(r + 16, &addr, 8);
	}
	td->td_retval[0] = 0;
	if (error == 0)
		error = copyout(b, (void *)(uintptr_t)baddr, bsize);
	if (error == 0 && (aflags & (NECP_FLOWF_ALLOW_NEXUS | NECP_FLOWF_BROWSE | NECP_FLOWF_RESOLVE)) != 0) {
		static const uint8_t none[16];
		struct necp_client *c;
		const uint8_t *told = f->id;

		mtx_lock(&necp_mtx);
		if ((c = necp_find(d, client)) == NULL)
			error = ENOENT;
		else {
			if ((aflags & NECP_FLOWF_USE_CLIENT) != 0)
				told = c->id;
			else if ((aflags & NECP_FLOWF_ON_BEHALF) != 0 && memcmp(behalf, none, 16) != 0)
				told = behalf;
			error = necp_ask_agent(c, b, f->id, told, aflags);
		}
		mtx_unlock(&necp_mtx);
	}
	if (error == 0) {
		struct necp_flow *o;

		mtx_lock(&necp_mtx);
		LIST_FOREACH(o, &necp_flows, link)
			if (o->pid == f->pid)
				nflows++;
		if (nflows >= 512)
			error = ENOMEM;
		else
			LIST_INSERT_HEAD(&necp_flows, f, link);
		mtx_unlock(&necp_mtx);
	}
	if (error != 0) {
		necp_flow_unmap(td->td_proc, f);
		free(f, M_DARWIN_NECP);
	}
out:
	free(b, M_DARWIN_NECP);
	return (error);
}

/* REMOVE_FLOW: the registration id; the blocks of the flow are unmapped */
static int
necp_remove_flow(struct thread *td, const uint8_t *id, uint32_t idlen)
{
	struct necp_flow *f, *found = NULL;

	if (idlen < 16)
		return (EINVAL);
	mtx_lock(&necp_mtx);
	LIST_FOREACH(f, &necp_flows, link)
		if (f->pid == td->td_proc->p_pid && memcmp(f->id, id, 16) == 0) { found = f; break; }
	if (found != NULL)
		LIST_REMOVE(found, link);
	mtx_unlock(&necp_mtx);
	if (found == NULL)
		return (ENOENT);
	necp_flow_unmap(td->td_proc, found);
	free(found, M_DARWIN_NECP);
	return (0);
}

/*
 * necp_client_action(necp_fd, action, client_id, client_id_len, buffer, buffer_size): the return value is the number of bytes written for the copy actions.
 */
static struct necp_client *
necp_find(struct necp_fdata *d, const uint8_t *id)
{
	struct necp_client *c;

	mtx_assert(&necp_mtx, MA_OWNED);
	LIST_FOREACH(c, &d->clients, link)
		if (memcmp(c->id, id, 16) == 0)
			return (c);
	return (NULL);
}

static int
necp_action(struct thread *td, struct darwin_args *uap, struct necp_fdata *d)
{
	uint32_t action = (uint32_t)uap->a[1], idlen = (uint32_t)uap->a[3], bsize = (uint32_t)uap->a[5];
	uint64_t idaddr = uap->a[2], baddr = uap->a[4];
	struct necp_client *c = NULL, *n;
	uint8_t id[16] = { 0 }, *buf = NULL;
	static const uint8_t noid[16];
	int error = 0;
	uint32_t len = 0;

	td->td_retval[0] = 0;
	if (idlen >= 16 && idaddr != 0 && action != NECP_ACTION_ADD && action != NECP_ACTION_COPY_LIST && action != NECP_ACTION_COPY_INTERFACE &&
	    (error = copyin((void *)(uintptr_t)idaddr, id, 16)) != 0)
		return (error);
	switch (action) {
	case NECP_ACTION_ADD:
		if (idlen < 16 || idaddr == 0 || baddr == 0 || bsize == 0 || bsize > NECP_MAX_PARAMS)
			return (EINVAL);
		if (necp_nclients >= NECP_MAX_CLIENTS)
			return (ENOMEM);
		c = malloc(sizeof(*c), M_DARWIN_NECP, M_WAITOK | M_ZERO);
		c->pid = td->td_proc->p_pid;
		c->uid = td->td_ucred->cr_uid;
		c->ruid = td->td_ucred->cr_ruid;
		if (bsize > 0) {
			c->params = malloc(bsize, M_DARWIN_NECP, M_WAITOK);
			if ((error = copyin((void *)(uintptr_t)baddr, c->params, bsize)) != 0) {
				necp_client_free(c);
				return (error);
			}
			c->plen = bsize;
		}
		arc4rand(c->id, 16, 0);
		c->id[6] = (c->id[6] & 0x0f) | 0x40; c->id[8] = (c->id[8] & 0x3f) | 0x80;	/* a version 4 UUID */
		if ((error = copyout(c->id, (void *)(uintptr_t)idaddr, 16)) != 0) {
			necp_client_free(c);
			return (error);
		}
		mtx_lock(&necp_mtx);
		CURVNET_SET(d->vnet);
		(void)necp_refresh(c);
		CURVNET_RESTORE();
		LIST_INSERT_HEAD(&d->clients, c, link);
		atomic_add_int(&necp_nclients, 1);
		necp_wake(d);
		mtx_unlock(&necp_mtx);
		return (0);
	case NECP_ACTION_REMOVE:
		mtx_lock(&necp_mtx);
		if ((c = necp_find(d, id)) != NULL)
			LIST_REMOVE(c, link);
		mtx_unlock(&necp_mtx);
		if (c == NULL)
			return (ENOENT);
		atomic_subtract_int(&necp_nclients, 1);
		necp_client_free(c);
		return (0);
	case NECP_ACTION_COPY_PARAMETERS:
	case NECP_ACTION_COPY_RESULT:
	case NECP_ACTION_COPY_UPDATED_RESULT:
	case NECP_ACTION_COPY_UPDATED_RESULT_FINAL: {
		bool params = action == NECP_ACTION_COPY_PARAMETERS, updated = action != NECP_ACTION_COPY_RESULT && !params;
		bool wild = memcmp(id, noid, 16) == 0;

		if (baddr == 0 || bsize == 0)
			return (EINVAL);
		const struct necp_asked *one = NULL;
		uint32_t cap = params ? NECP_MAX_PARAMS : NECP_RESULT_MAX;

		mtx_lock(&necp_mtx);
		if (wild && !params) {				/* an id of zeros: any client whose result was not read */
			LIST_FOREACH(c, &d->clients, link)
				if (c->unread)
					break;
		} else if ((c = necp_find(d, id)) == NULL) {
			if (!params)				/* the registration id of a flow: the path and that flow */
				LIST_FOREACH(c, &d->clients, link) {
					LIST_FOREACH(one, &c->asked, link)
						if (memcmp(one->id, id, 16) == 0)
							break;
					if (one != NULL)
						break;
				}
			if (c == NULL)
				error = ENOENT;
		}
		if (c != NULL && !params)
			cap = c->rlen + necp_extra(c, one, NULL);
		if (error == 0 && (buf = malloc(cap + 1, M_DARWIN_NECP, M_NOWAIT | M_ZERO)) == NULL)
			error = ENOMEM;
		if (error == 0 && c != NULL && params) {
			len = c->plen;
			if (len > 0)
				memcpy(buf, c->params, len);
		} else if (error == 0 && c != NULL && (!updated || c->unread)) {
			memcpy(buf, c->result, c->rlen);
			len = c->rlen + necp_extra(c, one, buf + c->rlen);
			if (len <= bsize || action == NECP_ACTION_COPY_UPDATED_RESULT_FINAL)
				c->unread = false;
		}
		mtx_unlock(&necp_mtx);
		if (error == 0 && len > bsize)
			error = EINVAL;
		else if (error == 0 && len > 0 && (error = copyout(buf, (void *)(uintptr_t)baddr, len)) == 0)
			td->td_retval[0] = len;
		free(buf, M_DARWIN_NECP);
		return (error);
	}
	case NECP_ACTION_COPY_LIST: {
		uint32_t cnt = 0, max;

		if (bsize < 4)
			return (EINVAL);
		max = MIN((bsize - 4) / 16, NECP_MAX_CLIENTS);
		buf = malloc(4 + max * 16, M_DARWIN_NECP, M_WAITOK | M_ZERO);
		mtx_lock(&necp_mtx);
		LIST_FOREACH(n, &d->clients, link)
			if (cnt < max)
				memcpy(buf + 4 + 16 * cnt++, n->id, 16);
		mtx_unlock(&necp_mtx);
		memcpy(buf, &cnt, 4);
		len = 4 + cnt * 16;
		if ((error = copyout(buf, (void *)(uintptr_t)baddr, len)) == 0)
			td->td_retval[0] = len;
		free(buf, M_DARWIN_NECP);
		return (error);
	}
	case NECP_ACTION_COPY_INTERFACE: {		/* the "client id" is the interface index in 4 bytes; struct necp_interface_details, 116 bytes */
		uint8_t det[116];
		uint32_t ix, v;
		struct ifnet *ifp;
		struct ifaddr *ifa;
		struct epoch_tracker et;

		if (idlen < 4 || bsize < sizeof(det) || (error = copyin((void *)(uintptr_t)idaddr, &ix, 4)) != 0)
			return (error != 0 ? error : EINVAL);
		memset(det, 0, sizeof(det));
		CURVNET_SET(TD_TO_VNET(td));
		NET_EPOCH_ENTER(et);
		if ((ifp = ifnet_byindex(ix)) != NULL) {	/* an unknown index is answered with zeros, as the Mac does */
			uint32_t flags = (ifp->if_flags & IFF_MULTICAST) ? 0x200 : 0;

			if ((ifp->if_flags & IFF_LOOPBACK) == 0)
				flags |= 0x2;			/* TXSTART, as the en interfaces of XNU */

			strlcpy((char *)det, ifp->if_xname, 24);
			v = ifp->if_index; memcpy(det + 24, &v, 4);
			v = 1; memcpy(det + 28, &v, 4);				/* generation */
			v = necp_if_type(ifp); memcpy(det + 32, &v, 4);
			CK_STAILQ_FOREACH(ifa, &ifp->if_addrhead, ifa_link)
				if (ifa->ifa_addr->sa_family == AF_INET && ifa->ifa_netmask != NULL && (ifp->if_flags & IFF_LOOPBACK) == 0) {
					memcpy(det + 92, &((struct sockaddr_in *)ifa->ifa_netmask)->sin_addr, 4);
					flags |= 0x80 | 0x1000;			/* HAS_NETMASK, IPV4_ROUTABLE */
					if ((ifp->if_flags & IFF_BROADCAST) != 0 && ifa->ifa_broadaddr != NULL) {
						memcpy(det + 96, &((struct sockaddr_in *)ifa->ifa_broadaddr)->sin_addr, 4);
						flags |= 0x100;			/* HAS_BROADCAST */
					}
					break;
				} else if (ifa->ifa_addr->sa_family == AF_INET6 && (ifp->if_flags & IFF_LOOPBACK) == 0 &&
				    !IN6_IS_ADDR_LINKLOCAL(&((struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr))
					flags |= 0x2000;			/* IPV6_ROUTABLE */
			memcpy(det + 40, &flags, 4);
			v = ifp->if_mtu; memcpy(det + 44, &v, 4);
		}
		NET_EPOCH_EXIT(et);
		CURVNET_RESTORE();
		return (copyout(det, (void *)(uintptr_t)baddr, sizeof(det)));
	}
	case NECP_ACTION_AGENT: {		/* TLVs: trigger, assert, unassert, report an error */
		uint32_t off = 0, l;

		if (baddr == 0 || bsize == 0 || bsize > NECP_MAX_PARAMS)
			return (EINVAL);
		buf = malloc(bsize, M_DARWIN_NECP, M_WAITOK);
		if ((error = copyin((void *)(uintptr_t)baddr, buf, bsize)) != 0) {
			free(buf, M_DARWIN_NECP);
			return (error);
		}
		mtx_lock(&necp_mtx);
		if ((c = necp_find(d, id)) == NULL)
			error = ENOENT;
		while (error == 0 && off + 5 <= bsize) {
			uint8_t type = buf[off], *v = buf + off + 5;
			int i, slot;

			memcpy(&l, buf + off + 1, 4);
			if (l > bsize - off - 5)
				break;
			off += 5 + l;
			if (l < 16)
				continue;
			if (type == NECP_PARAM_TRIGGER_AGENT)
				error = necp_agent_message(v, c->id, 13, NULL, 0);
			else if (type == NECP_PARAM_REPORT_AGENT_ERROR && l >= 20) {
				int32_t code;

				memcpy(&code, v + 16, 4);
				error = necp_agent_message(v, c->id, 26, &code, 4);
			} else if (type == NECP_PARAM_AGENT_ADD_MEMBERS || type == NECP_PARAM_AGENT_REMOVE_MEMBERS) {
				uint32_t af;

				if (!necp_agent_lookup(v, NULL, &af, NULL))
					error = ENOENT;
				else if ((af & NECP_AF_GROUPS) == 0 || (af & NECP_AF_ACTIVE) == 0)
					error = EINVAL;
				else				/* ADD_GROUP_MEMBERS 18, REMOVE_GROUP_MEMBERS 19 */
					error = necp_agent_message(v, c->id, type == NECP_PARAM_AGENT_ADD_MEMBERS ? 18 : 19, v + 16, l - 16);
			} else if (type == NECP_PARAM_ASSERT_AGENT || type == NECP_PARAM_UNASSERT_AGENT) {
				static const uint8_t none[16];

				for (slot = -1, i = 0; i < (int)nitems(c->asserted); i++)
					if (memcmp(c->asserted[i], v, 16) == 0 || (type == NECP_PARAM_ASSERT_AGENT && slot < 0 && memcmp(c->asserted[i], none, 16) == 0))
						slot = i;
				if ((error = necp_agent_message(v, c->id, type == NECP_PARAM_ASSERT_AGENT ? 14 : 15, NULL, 0)) == 0 && slot >= 0)
					memcpy(c->asserted[slot], type == NECP_PARAM_ASSERT_AGENT ? v : none, 16);
			}
		}
		mtx_unlock(&necp_mtx);
		free(buf, M_DARWIN_NECP);
		return (error);
	}
	case NECP_ACTION_COPY_AGENT: {		/* the "client id" is the agent's uuid */
		uint32_t alen = 0;

		if (idlen < 16 || baddr == 0 || bsize == 0)
			return (EINVAL);
		buf = malloc(216 + 4096, M_DARWIN_NECP, M_WAITOK);
		if ((error = necp_agent_copy(id, buf, MIN(bsize, 216 + 4096), &alen)) == 0)
			error = copyout(buf, (void *)(uintptr_t)baddr, alen);
		free(buf, M_DARWIN_NECP);
		return (error);
	}
	case NECP_ACTION_AGENT_USE: {		/* struct necp_agent_use_parameters { uuid; u64 out_use_count } */
		struct { uint8_t uuid[16]; uint64_t count; } u;

		if (bsize < sizeof(u) || (error = copyin((void *)(uintptr_t)baddr, &u, sizeof(u))) != 0)
			return (error != 0 ? error : EINVAL);
		if ((error = necp_agent_use(u.uuid, &u.count)) == 0)
			error = copyout(&u, (void *)(uintptr_t)baddr, sizeof(u));
		return (error);
	}
	case NECP_ACTION_ADD_FLOW:
		mtx_lock(&necp_mtx);
		c = necp_find(d, id);
		mtx_unlock(&necp_mtx);
		if (c == NULL)
			return (ENOENT);
		return (necp_add_flow(td, d, id, baddr, bsize));
	case NECP_ACTION_REMOVE_FLOW: {			/* the "client id" is the registration id here */
		struct necp_asked *q = NULL;

		if (idlen < 16)
			return (EINVAL);
		mtx_lock(&necp_mtx);
		LIST_FOREACH(c, &d->clients, link) {
			LIST_FOREACH(q, &c->asked, link)
				if (memcmp(q->id, id, 16) == 0)
					break;
			if (q != NULL) {
				LIST_REMOVE(q, link);
				necp_asked_drop(q);
				c->unread = true;
				necp_wake(d);
				break;
			}
		}
		mtx_unlock(&necp_mtx);
		error = necp_remove_flow(td, id, idlen);
		return (q != NULL && error == ENOENT ? 0 : error);
	}
	case NECP_ACTION_REQUEST_NEXUS: {		/* a client of one flow: the provider of its interface option, told the client id */
		uint8_t agent[16], rid[16];
		uint32_t off = 0, l;
		bool found = false;

		mtx_lock(&necp_mtx);
		if ((c = necp_find(d, id)) == NULL)
			error = ENOENT;
		while (c != NULL && off + 5 <= c->rlen) {
			memcpy(&l, c->result + off + 1, 4);
			if (c->result[off] == R_INTERFACE_OPTION && l == 24) {
				memcpy(agent, c->result + off + 5 + 8, 16);
				found = true;
				break;
			}
			off += 5 + l;
		}
		if (c != NULL && !found)
			error = ENETDOWN;
		if (error == 0) {
			arc4rand(rid, 16, 0);
			error = necp_ask_agent(c, agent, rid, c->id, NECP_FLOWF_ALLOW_NEXUS | NECP_FLOWF_USE_CLIENT);
		}
		mtx_unlock(&necp_mtx);
		return (error);
	}
	case NECP_ACTION_ACQUIRE_TOKEN: {		/* the "client id" is the agent's uuid */
		uint32_t tlen = 0;

		if (idlen != 16 || idaddr == 0 || baddr == 0 || bsize == 0)
			return (EINVAL);
		if ((error = necp_agent_token(id, (void *)(uintptr_t)baddr, bsize, &tlen)) == 0)
			td->td_retval[0] = tlen;
		return (error);
	}
	case NECP_ACTION_CLAIM:
	case NECP_ACTION_UPDATE_CACHE:
		return (0);
	case NECP_ACTION_MAP_SYSCTLS:
		return (ENOTSUP);
	default:
		if (darwin_necp_trace)
			printf("darwinator: %s[%d]: necp_client_action %u is not implemented\n", td->td_proc->p_comm, td->td_proc->p_pid, action);
		return (action <= 27 ? ENOTSUP : EINVAL);
	}
}

/*
 * necp_client_action(necp_fd, action, client_id, client_id_len, buffer, buffer_size): the return value is the number of bytes written for the copy actions.
 */
static int
darwin_necp_client_action(struct thread *td, struct darwin_args *uap)
{
	cap_rights_t rights;
	struct file *fp;
	int error;

	if ((error = fget(td, (int)uap->a[0], cap_rights_init_one(&rights, CAP_READ), &fp)) != 0)
		return (error);
	if (fp->f_ops != &necp_fileops)
		error = EINVAL;			/* also a session descriptor */
	else
		error = necp_action(td, uap, fp->f_data);
	if (darwin_necp_trace)
		printf("darwinator: %s[%d]: necp_client_action(fd %d, action %u) -> %d, %ld\n", td->td_proc->p_comm, td->td_proc->p_pid, (int)uap->a[0],
		    (u_int)uap->a[1], error, (long)td->td_retval[0]);
	fdrop(fp, td);
	return (error);
}

void
darwin_necp_exit(struct proc *p)
{
	struct necp_flow *f, *ft;

	mtx_lock(&necp_mtx);
	LIST_FOREACH_SAFE(f, &necp_flows, link, ft)
		if (f->pid == p->p_pid) {
			LIST_REMOVE(f, link);
			free(f, M_DARWIN_NECP);		/* the address space goes with the process */
		}
	mtx_unlock(&necp_mtx);
}

/* one entry of the Darwin system call table, when nothing else has it */
int
necp_sysent(int num, int nargs, sy_call_t *fn, const char *name)
{
	if (darwin_sysent[num].sy_call != NULL)
		return (EEXIST);
	darwin_sysent[num] = (struct sysent){ .sy_narg = nargs, .sy_call = fn, .sy_auevent = AUE_NULL, .sy_thrcnt = SY_THR_STATIC };
	darwin_syscallnames[num] = name;
	return (0);
}

void
darwin_necp_syscalls_init(void)
{
	necp_sysent(460, 3, (sy_call_t *)darwin_necp_match_policy, "necp_match_policy");
	necp_sysent(501, 1, (sy_call_t *)darwin_necp_open, "necp_open");
	necp_sysent(502, 6, (sy_call_t *)darwin_necp_client_action, "necp_client_action");
}
