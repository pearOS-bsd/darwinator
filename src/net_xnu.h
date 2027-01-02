/*
 * net_xnu.h: the network interface of XNU as a program of macOS sees it (structures, numbers), and the entry points of the translation to FreeBSD's network stack.
 *
 * The layouts and numbers are those of Apple's public headers (xnu bsd/net/if.h, route.h, if_var.h, sys/sockio.h, netinet6/in6_var.h ...: APSL 2.0, read for the numbers only, no code
 * is copied) and were checked by compiling the same structures on macOS 26.7.2 (tests/net/layout.mac.txt).  See docs development/NET-XNU.md.
 * BSD-2-Clause, pearOS.
 */
#ifndef _NET_XNU_H_
#define _NET_XNU_H_

#include <sys/types.h>

struct thread;
struct darwin_args;
struct sockaddr;

/* EOPNOTSUPP is 102 on Darwin and 45 (the number of ENOTSUP there) on FreeBSD: a program of macOS compares with 102.  DARWIN_ERRNO_RAW (0x1000, darwin_abi.h) hands a Darwin number over as it is */
#define	NXNU_EOPNOTSUPP		(0x1000 + 102)

#define	NXNU_AF_INET6		30
#define	NXNU_AF_SYSTEM		32
#define	NXNU_CTL_NET_NAMED	111		/* the first level of the number that nxnu_sysctl_name2oid gives a name of net.* (the table in syscalls_more.c uses 110) */

/* sysctl CTL_NET, PF_ROUTE: NET_RT_* of XNU */
#define	NXNU_NET_RT_DUMP	1
#define	NXNU_NET_RT_FLAGS	2
#define	NXNU_NET_RT_IFLIST	3
#define	NXNU_NET_RT_STAT	4
#define	NXNU_NET_RT_TRASH	5
#define	NXNU_NET_RT_IFLIST2	6
#define	NXNU_NET_RT_DUMP2	7
#define	NXNU_NET_RT_FLAGS_PRIV	10

/* routing message types of XNU that FreeBSD has under another number or does not have */
#define	NXNU_RTM_IFINFO2	0x12
#define	NXNU_RTM_NEWMADDR2	0x13
#define	NXNU_RTM_GET2		0x14

#define	NXNU_RTAX_DST		0
#define	NXNU_RTAX_GATEWAY	1
#define	NXNU_RTAX_NETMASK	2
#define	NXNU_RTAX_GENMASK	3
#define	NXNU_RTAX_IFP		4
#define	NXNU_RTAX_IFA		5
#define	NXNU_RTAX_AUTHOR	6
#define	NXNU_RTAX_BRD		7
#define	NXNU_RTAX_MAX		8

/* struct if_data of XNU (96 bytes, all counters 32 bits) */
struct nxnu_if_data {
	uint8_t		ifi_type, ifi_typelen, ifi_physical, ifi_addrlen, ifi_hdrlen, ifi_recvquota, ifi_xmitquota, ifi_unused1;
	uint32_t	ifi_mtu, ifi_metric, ifi_baudrate;
	uint32_t	ifi_ipackets, ifi_ierrors, ifi_opackets, ifi_oerrors, ifi_collisions, ifi_ibytes, ifi_obytes, ifi_imcasts, ifi_omcasts, ifi_iqdrops, ifi_noproto;
	uint32_t	ifi_recvtiming, ifi_xmittiming;
	int32_t		ifi_lastchange_sec, ifi_lastchange_usec;
	uint32_t	ifi_unused2, ifi_hwassist, ifi_reserved1, ifi_reserved2;
};

/* struct if_data64 of XNU (128 bytes, 64 bit counters, packed to 4) */
struct nxnu_if_data64 {
	uint8_t		ifi_type, ifi_typelen, ifi_physical, ifi_addrlen, ifi_hdrlen, ifi_recvquota, ifi_xmitquota, ifi_unused1;
	uint32_t	ifi_mtu, ifi_metric;
	uint64_t	ifi_baudrate, ifi_ipackets, ifi_ierrors, ifi_opackets, ifi_oerrors, ifi_collisions, ifi_ibytes, ifi_obytes, ifi_imcasts, ifi_omcasts, ifi_iqdrops, ifi_noproto;
	uint32_t	ifi_recvtiming, ifi_xmittiming;
	int32_t		ifi_lastchange_sec, ifi_lastchange_usec;
} __attribute__((packed, aligned(4)));

struct nxnu_if_msghdr {			/* 112 */
	uint16_t	ifm_msglen;
	uint8_t		ifm_version, ifm_type;
	int32_t		ifm_addrs, ifm_flags;
	uint16_t	ifm_index;
	struct nxnu_if_data ifm_data;
};

struct nxnu_if_msghdr2 {		/* 160 */
	uint16_t	ifm_msglen;
	uint8_t		ifm_version, ifm_type;
	int32_t		ifm_addrs, ifm_flags;
	uint16_t	ifm_index;
	int32_t		ifm_snd_len, ifm_snd_maxlen, ifm_snd_drops, ifm_timer;
	struct nxnu_if_data64 ifm_data;
};

struct nxnu_ifa_msghdr {		/* 20 */
	uint16_t	ifam_msglen;
	uint8_t		ifam_version, ifam_type;
	int32_t		ifam_addrs, ifam_flags;
	uint16_t	ifam_index;
	int32_t		ifam_metric;
};

struct nxnu_ifma_msghdr2 {		/* 20 */
	uint16_t	ifmam_msglen;
	uint8_t		ifmam_version, ifmam_type;
	int32_t		ifmam_addrs, ifmam_flags;
	uint16_t	ifmam_index;
	int32_t		ifmam_refcount;
};

struct nxnu_rt_metrics {		/* 56 */
	uint32_t	rmx_locks, rmx_mtu, rmx_hopcount;
	int32_t		rmx_expire;
	uint32_t	rmx_recvpipe, rmx_sendpipe, rmx_ssthresh, rmx_rtt, rmx_rttvar, rmx_pksent, rmx_state, rmx_filler[3];
};

struct nxnu_rt_msghdr {			/* 92 */
	uint16_t	rtm_msglen;
	uint8_t		rtm_version, rtm_type;
	uint16_t	rtm_index;
	int32_t		rtm_flags, rtm_addrs, rtm_pid, rtm_seq, rtm_errno, rtm_use;
	uint32_t	rtm_inits;
	struct nxnu_rt_metrics rtm_rmx;
};

struct nxnu_rt_msghdr2 {		/* 92 */
	uint16_t	rtm_msglen;
	uint8_t		rtm_version, rtm_type;
	uint16_t	rtm_index;
	int32_t		rtm_flags, rtm_addrs, rtm_refcnt, rtm_parentflags, rtm_reserved;
	int32_t		rtm_use;
	uint32_t	rtm_inits;
	struct nxnu_rt_metrics rtm_rmx;
};

/* route flags of XNU that FreeBSD does not have or numbers differently */
#define	NXNU_RTF_CLONING	0x100
#define	NXNU_RTF_PRCLONING	0x10000
#define	NXNU_RTF_WASCLONED	0x20000
#define	NXNU_RTF_IFSCOPE	0x1000000
#define	NXNU_RTF_GLOBAL		0x40000000

/* a buffer that a conversion fills (cap is fixed by the caller) */
struct nxnu_buf {
	char	*p;
	size_t	len, cap;
};

/* net_xnu_route.c: FreeBSD's routing messages as XNU's */
int	nxnu_conv_iflist(const char *in, size_t inlen, const char *mc, size_t mclen, bool two, struct nxnu_buf *out);
int	nxnu_conv_dump(struct thread *td, const char *in, size_t inlen, bool two, int msgtype, struct nxnu_buf *out);
size_t	nxnu_sa_out_pub(const struct sockaddr *sa, int rtax, int index, char *dst);

/* net_xnu_names.c: en0, en1 ... */
void	nxnu_names_init(void);
void	nxnu_names_fini(void);

/* net_xnu_ioreg.c: the Ethernet interfaces for the IOKit registry */
struct nxnu_ioif {
	char		name[16], prefix[16];
	unsigned	unit, index, flags;
	int		mtu;
	uint64_t	baud;
	uint8_t		mac[6];
	bool		primary;
};
int	nxnu_io_ifaces(struct nxnu_ioif *out, int max);

/* net_xnu_kev.c */
int	nxnu_socket_system(struct thread *td, int type, int proto);
bool	nxnu_is_kev(struct thread *td, int fd);
void	nxnu_kev_unregister(void);
int	nxnu_kev_recv(struct thread *td, int fd, void *buf, size_t len);
int	nxnu_kev_recvmsg(struct thread *td, int fd, void *umsg);
void	nxnu_kev_post(uint32_t cls, uint32_t sub, uint32_t code, const void *data, size_t datalen);
/* net_xnu_utun.c: the kernel control com.apple.net.utun_control */
struct file;
int	nxnu_utun_connect(struct thread *td, struct file *fp, uint32_t sc_unit);
bool	nxnu_is_utun(struct thread *td, int fd);
int	nxnu_utun_sockopt(struct thread *td, int fd, int level, int name, void *uval, uint32_t len, void *ulen, bool set);
/* net_xnu_agent.c: the network agents (kernel control com.apple.net.netagent) */
int	nxnu_agent_socket(struct thread *td);
bool	nxnu_is_agent(struct thread *td, int fd);
int	nxnu_agent_connect(struct thread *td, int fd, const void *uaddr, uint32_t len);
int	nxnu_agent_sockopt(struct thread *td, int fd, int level, int name, void *uval, uint32_t len, void *ulen, bool set);
int	nxnu_agent_ioctl(struct thread *td, u_long com, void *uaddr, bool *handled);
void	nxnu_agent_departed(u_int ifindex);
void	nxnu_agent_fini(void);
/* syscalls_necp_policy.c: a Darwin program connects or sends: the policies may drop it or scope it */
int	darwin_necp_socket_check(struct thread *td, int fd, const struct sockaddr *to);
/* net_xnu_scope.c: interface-scoped routes (RTF_IFSCOPE) */
struct socket;
void	nxnu_scope_init(void);
void	nxnu_scope_fini(void);

/* net_xnu_necpattr.c: SO_NECP_ATTRIBUTES and the tracker marks */
bool	nxnu_necpattr_sockopt(struct thread *td, struct darwin_args *uap, bool set, int *res);
void	nxnu_necpattr_fini(void);
void	nxnu_scope_listen(struct socket *so);
void	nxnu_scope_unlisten(struct socket *so);
u_int	nxnu_scope_of_fib(uint32_t fib);
uint32_t nxnu_scope_fib_of(u_int ifindex);	/* 0: no table of its own */
int	nxnu_scope_bind(struct thread *td, int fd, u_int ifindex);
int	nxnu_scope_bound(struct thread *td, int fd, u_int *ifindex);
int	nxnu_scope_rt_write(struct socket *so, char *in, size_t len, struct thread *td);
int	nxnu_scope_dump(struct thread *td, int fam, char **bufp, size_t *lenp);
void	nxnu_path_changed(void);
/* net_xnu_route.c, for the dump of one table */
int	nxnu_bsd_rtdump_fib(struct thread *td, int fam, int fib, char **bufp, size_t *lenp);
void	*nxnu_alloc_rtbuf(size_t len);
void	nxnu_free_rtbuf(void *p);
/* net_xnu_bpf.c */
void	nxnu_bpf_attach(struct thread *td, int fd);
int	nxnu_bpf_ioctl(struct thread *td, int fd, u_long com, void *uaddr, bool *handled);
/* syscalls_necp.c: a path may have changed */
void	darwin_necp_path_update(void);
/* net_xnu_route.c: the module is unloading */
void	nxnu_net_fini(void);

/* net_xnu_rtsock.c */
void	nxnu_rt_attach(struct thread *td, int fd);

/* net_xnu_sockopt.c */
int	nxnu_sockopt(struct thread *td, struct darwin_args *uap, bool set, int *res);

/* net_xnu_ioctl.c */
int	nxnu_ioctl(struct thread *td, int fd, u_long com, void *uaddr, bool *handled);

/* net_xnu_route.c */
int	nxnu_net_sysctl(struct thread *td, int *mib, u_int namelen, void *old, void *uoldlenp, void *new, size_t newlen);
int	nxnu_sysctl_name2oid(struct thread *td, const char *name, int *oid, u_int *oidlen);
int	nxnu_sysctlbyname(struct thread *td, const char *name, void *old, void *uoldlenp, void *new, size_t newlen, bool *handled);
size_t	nxnu_pack_sockaddrs(const char *src, size_t srclen, int addrs, int index, char *dst, size_t dstmax, int *newaddrs);
uint32_t nxnu_flags_from_bsd(int bsd);

#endif
