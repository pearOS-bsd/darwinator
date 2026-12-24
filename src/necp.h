/*
 * necp.h: shared parts of NECP (syscalls_necp.c: clients and paths; syscalls_necp_policy.c: policy sessions; net_xnu_agent.c: network agents).  Numbers and layouts
 * are those of XNU's private headers bsd/net/necp.h and network_agent.h (APSL 2.0, read for the numbers; no code is copied).  BSD-2-Clause, pearOS.
 */
#ifndef _DARWIN_NECP_H_
#define _DARWIN_NECP_H_

/* parameters of a client and conditions of a policy (one number space) */
#define	NECP_COND_DEFAULT		0
#define	NECP_COND_APPLICATION		1
#define	NECP_COND_REAL_APPLICATION	2
#define	NECP_COND_DOMAIN		3
#define	NECP_COND_ACCOUNT		4
#define	NECP_COND_ENTITLEMENT		5
#define	NECP_COND_PID			6
#define	NECP_COND_UID			7
#define	NECP_COND_ALL_INTERFACES	8
#define	NECP_COND_BOUND_INTERFACE	9
#define	NECP_COND_TRAFFIC_CLASS		10
#define	NECP_COND_IP_PROTOCOL		11
#define	NECP_COND_LOCAL_ADDR		12
#define	NECP_COND_REMOTE_ADDR		13
#define	NECP_COND_LOCAL_ADDR_RANGE	14
#define	NECP_COND_REMOTE_ADDR_RANGE	15
#define	NECP_COND_AGENT_TYPE		16
#define	NECP_COND_HAS_CLIENT		17
#define	NECP_COND_LOCAL_NETWORKS	18
#define	NECP_COND_FLOW_IP_PROTOCOL	19
#define	NECP_COND_FLOW_LOCAL_ADDR	20
#define	NECP_COND_FLOW_REMOTE_ADDR	21
#define	NECP_COND_FLOW_LOCAL_RANGE	22
#define	NECP_COND_FLOW_REMOTE_RANGE	23
#define	NECP_COND_CLIENT_FLAGS		24
#define	NECP_COND_FLOW_LOCAL_EMPTY	25
#define	NECP_COND_FLOW_REMOTE_EMPTY	26
#define	NECP_COND_PLATFORM_BINARY	27
#define	NECP_COND_SDK_VERSION		28
#define	NECP_COND_SIGNING_ID		29
#define	NECP_COND_PF_TAGS		30
#define	NECP_COND_FLOW_IS_LOOPBACK	31
#define	NECP_COND_DELEGATE_PLATFORM	32
#define	NECP_COND_SCHEME_PORT		37
#define	NECP_COND_DOMAIN_FILTER		38
#define	NECP_COND_REAL_UID		40
#define	NECP_COND_URL			42
#define	NECP_COND_BOUND_IF_FLAGS	43

#define	NECP_COND_NEGATIVE		0x01
#define	NECP_COND_EXACT			0x02

/* only parameters of clients */
#define	NECP_PARAM_PROHIBIT_INTERFACE	100
#define	NECP_PARAM_PROHIBIT_IF_TYPE	101
#define	NECP_PARAM_PROHIBIT_AGENT	102
#define	NECP_PARAM_PROHIBIT_AGENT_TYPE	103
#define	NECP_PARAM_REQUIRE_IF_TYPE	111
#define	NECP_PARAM_REQUIRE_AGENT	112
#define	NECP_PARAM_REQUIRE_AGENT_TYPE	113
#define	NECP_PARAM_PREFER_AGENT		122
#define	NECP_PARAM_PREFER_AGENT_TYPE	123
#define	NECP_PARAM_TRIGGER_AGENT	130
#define	NECP_PARAM_ASSERT_AGENT		131
#define	NECP_PARAM_UNASSERT_AGENT	132
#define	NECP_PARAM_AGENT_ADD_MEMBERS	133
#define	NECP_PARAM_AGENT_REMOVE_MEMBERS	134
#define	NECP_PARAM_REPORT_AGENT_ERROR	135
#define	NECP_PARAM_REMOTE_ENDPOINT	201
#define	NECP_PARAM_FLAGS		250

#define	NECP_PARAM_FLAG_BROWSE		0x0002
#define	NECP_PARAM_FLAG_LISTENER	0x0008
#define	NECP_PARAM_FLAG_MULTIPATH	0x0001
#define	NECP_PARAM_FLAG_CUSTOM_ETHER	0x0200
#define	NECP_PARAM_FLAG_CUSTOM_IP	0x0400
#define	NECP_PARAM_FLAG_INTERPOSE	0x0800

/* NETAGENT_FLAG_* */
#define	NECP_AF_ACTIVE			0x2
#define	NECP_AF_VOLUNTARY		0x10
#define	NECP_AF_SPECIFIC_USE		0x20
#define	NECP_AF_NETWORK_PROVIDER	0x40
#define	NECP_AF_NEXUS_PROVIDER		0x80
#define	NECP_AF_NEXUS_LISTENER		0x400
#define	NECP_AF_CUSTOM_ETHER		0x2000
#define	NECP_AF_CUSTOM_IP		0x4000
#define	NECP_AF_INTERPOSE		0x8000
#define	NECP_AF_GROUPS			0x20000
#define	NECP_AF_NEXUS			(NECP_AF_NEXUS_PROVIDER | NECP_AF_NEXUS_LISTENER | NECP_AF_CUSTOM_ETHER | NECP_AF_CUSTOM_IP | NECP_AF_INTERPOSE)

/* policy results */
#define	NECP_RESULT_NONE		0
#define	NECP_RESULT_PASS		1
#define	NECP_RESULT_SKIP		2
#define	NECP_RESULT_DROP		3
#define	NECP_RESULT_SOCKET_DIVERT	4
#define	NECP_RESULT_SOCKET_FILTER	5
#define	NECP_RESULT_IP_TUNNEL		6
#define	NECP_RESULT_SOCKET_SCOPED	12
#define	NECP_RESULT_ROUTE_RULES		13
#define	NECP_RESULT_USE_NETAGENT	14
#define	NECP_RESULT_NETAGENT_SCOPED	15
#define	NECP_RESULT_SCOPED_DIRECT	16
#define	NECP_RESULT_ALLOW_UNENTITLED	17
#define	NECP_RESULT_REMOVE_NETAGENT	18
#define	NECP_RESULT_REMOVE_AGENT_TYPE	19

#define	NECP_MAX_NETAGENTS		16
#define	NECP_AGENT_USE_SCOPE		0x01
#define	NECP_AGENT_USE_REMOVE		0x02

/* the functional types of XNU (net/if.h) */
#define	NECP_FT_LOOPBACK		1
#define	NECP_FT_WIRED			2
#define	NECP_FT_WIFI			3

struct necp_agent_type {
	char		domain[32], type[32];
};

/* struct necp_aggregate_result: what necp_match_policy gives back (688 bytes) */
struct necp_aggregate {
	uint32_t		result, param, filter, divert, routed, policy_id, skip_id;
	uint8_t			agents[NECP_MAX_NETAGENTS][16];
	uint32_t		agent_flags[NECP_MAX_NETAGENTS];
	struct necp_agent_type	remove_types[4];
	uint8_t			nat64[80];
	uint8_t			mss;
};
CTASSERT(sizeof(struct necp_aggregate) == 688);

/* what a client (or a socket) is, for the policies */
struct necp_info {
	const uint8_t		*tlv;		/* the parameters, may be NULL */
	uint32_t		tlvlen;
	struct sockaddr_storage	local, remote;	/* FreeBSD's form; ss_family 0: none */
	u_int			bound;		/* interface index */
	uint16_t		protocol;
	uint32_t		traffic_class, client_flags;
	pid_t			pid;
	uid_t			uid, ruid;
	bool			has_client, socket, on_link;
};

/* syscalls_necp_policy.c */
extern u_int darwin_necp_npolicies;		/* applied policies */
void	necp_policy_match(const struct necp_info *i, struct necp_aggregate *a);
void	necp_policy_syscalls_init(void);
void	necp_policy_fini(void);

/* net_xnu_agent.c */
bool	necp_agent_lookup(const uint8_t *uuid, struct necp_agent_type *type, uint32_t *flags, uint32_t *generation);
int	necp_agent_interface(u_int ifindex, uint8_t (*uuids)[16], int max);
int	necp_agent_copy(const uint8_t *uuid, void *buf, uint32_t size, uint32_t *len);
int	necp_agent_message(const uint8_t *uuid, const uint8_t *client, uint8_t type, const void *extra, uint32_t elen);
int	necp_agent_token(const uint8_t *uuid, void *uaddr, uint32_t size, uint32_t *len);
int	necp_agent_use(const uint8_t *uuid, uint64_t *count);

/* syscalls_necp_domain.c */
bool	necp_domain_match(uint32_t id, const char *name, uint32_t len);
int	necp_domain_action(const void *owner, uint32_t action, const void *in, size_t inlen, void *out, size_t outlen);
void	necp_domain_session_closed(const void *owner);

/* syscalls_necp.c */
int	necp_assign_result(const uint8_t *agent, const uint8_t *id, const uint8_t *data, uint32_t len);
int	necp_assign_group(const uint8_t *id, const uint8_t *data, uint32_t len);
int	necp_sysent(int num, int nargs, sy_call_t *fn, const char *name);

#endif
