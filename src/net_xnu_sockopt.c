/*
 * net_xnu_sockopt.c: socket options of XNU on FreeBSD's sockets.  The option numbers of SOL_SOCKET up to SO_TYPE, IPPROTO_IP (partly, see darwinator.h) and IPPROTO_TCP's first four are
 * the same; the rest is not: IPPROTO_IPV6's RECVPKTINFO / RECVTCLASS / TCLASS, TCP's keep-alive timers, and a few hundred options that only XNU has (SO_TRAFFIC_CLASS,
 * SO_NOAPNFALLBK, IP_BOUND_IF ...).  An option that only XNU has and that changes nothing a program can see here (traffic classes, interface binding of a socket that
 * has one interface, "defunct" sockets) is accepted by setsockopt and reads as 0, as a socket of XNU without that feature configured does; one that has a counterpart is mapped.
 * Numbers: xnu bsd/sys/socket.h, netinet/in.h, netinet6/in6.h, netinet/tcp.h (APSL 2.0, numbers only).  BSD-2-Clause, pearOS.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/proc.h>
#include <sys/sysent.h>
#include <sys/socket.h>
#include <sys/syscallsubr.h>
#include <sys/sockio.h>
#include <sys/filio.h>
#include <sys/ttycom.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

#include "darwinator.h"
#include "net_xnu.h"

#define	X_SO_NREAD		0x1020
#define	X_SO_NWRITE		0x1024
#define	X_SO_LINGER_SEC		0x1080
#define	X_SO_DELEGATED		0x1107
#define	X_SO_DELEGATED_UUID	0x1108

/*
 * XNU so_set_effective_pid / so_set_effective_uuid: a socket may always be said to work for the program itself; for another one it needs root or the entitlement (EACCES).  Delegation is
 * not kept (nothing here accounts traffic).  Answers measured on macOS 26.7.2; getsockopt of either is ENOPROTOOPT.
 */
static int
nxnu_delegate(struct thread *td, struct darwin_args *uap, int name)
{
	uint8_t uuid[16], own[16];
	static const uint8_t nil[16];
	socklen_t len = (socklen_t)uap->a[4];
	bool priv;
	int error, pid, type;
	socklen_t tl = sizeof(type);

	error = kern_getsockopt(td, (int)uap->a[0], SOL_SOCKET, SO_TYPE, &type, UIO_SYSSPACE, &tl);
	if (error != 0)
		return (error);
	priv = td->td_ucred->cr_uid == 0 || darwin_has_entitlement(td, "com.apple.private.network.socket-delegate");
	if (name == X_SO_DELEGATED) {
		if (len < sizeof(pid))
			return (EINVAL);
		if ((error = copyin((void *)uap->a[3], &pid, sizeof(pid))) != 0)
			return (error);
		if (pid == 0)
			return (EINVAL);
		if (pid == td->td_proc->p_pid)
			return (0);
		if (!priv)
			return (EACCES);
		struct proc *p = pfind(pid);
		if (p == NULL)
			return (ESRCH);
		PROC_UNLOCK(p);
		return (0);
	}
	if (len < sizeof(uuid))
		return (EINVAL);
	if ((error = copyin((void *)uap->a[3], uuid, sizeof(uuid))) != 0)
		return (error);
	if (memcmp(uuid, nil, 16) == 0)
		return (EINVAL);
	darwin_exe_uuid(td->td_proc, own);
	return (memcmp(uuid, own, 16) == 0 || priv ? 0 : EACCES);
}

/* what a setsockopt accepts and ignores; what getsockopt answers 0 for */
enum { M_MAP = 0, M_IGNORE = 1 };

/* IPPROTO_IPV6: XNU's numbers that FreeBSD has under another one */
static int
nxnu_ip6_name(int name, int *out)
{
	switch (name) {
	case 61:	*out = IPV6_RECVPKTINFO; return (M_MAP);	/* XNU RECVPKTINFO 61 */
	case 35:	*out = IPV6_RECVTCLASS; return (M_MAP);		/* XNU RECVTCLASS 35 */
	case 36:	*out = IPV6_TCLASS; return (M_MAP);		/* XNU TCLASS 36 */
	case 28: case 29: case 30:				/* IPSEC_POLICY, FAITH, FW_* */
		return (M_IGNORE);
	default:
		*out = name;
		return (M_MAP);
	}
}

static int
nxnu_tcp_name(int name, int *out)
{
	switch (name) {
	case 0x10:	*out = TCP_KEEPIDLE; return (M_MAP);		/* TCP_KEEPALIVE of XNU: idle seconds */
	case 0x101:	*out = TCP_KEEPINTVL; return (M_MAP);
	case 0x102:	*out = TCP_KEEPCNT; return (M_MAP);
	case 1: case 2: case 4: case 8:
		*out = name;						/* NODELAY, MAXSEG, NOPUSH, NOOPT */
		return (M_MAP);
	default:
		return (M_IGNORE);
	}
}

static int
nxnu_ip_name(int name, int *out)
{
	switch (name) {
	case 26: case 23:			/* IP_PKTINFO, IP_STRIPHDR */
		return (M_IGNORE);
	default:
		if (name >= 0x80 && name != 0)			/* IP_NO_IFT_CELLULAR, IP_OUT_IF ... */
			return (M_IGNORE);
		*out = darwin_ipopt_to_bsd(name);
		return (M_MAP);
	}
}

static int
nxnu_sol_name(int name, int *out)
{
	switch (name) {
	case 0x1: case 0x2: case 0x4: case 0x8: case 0x10: case 0x20: case 0x40: case 0x80: case 0x100: case 0x200: case 0x400: case 0x1000:
	case 0x1001: case 0x1002: case 0x1003: case 0x1004: case 0x1005: case 0x1006: case 0x1007: case 0x1008:
		*out = name;			/* DEBUG .. TYPE: the same on both (not 0x800, which is SO_TIMESTAMP_MONOTONIC here and SO_NOSIGPIPE there) */
		return (M_MAP);
	case 0x1022:
		*out = SO_NOSIGPIPE;
		return (M_MAP);
	}
	if (name == X_SO_LINGER_SEC) {
		*out = SO_LINGER;
		return (M_MAP);
	}
	return (M_IGNORE);					/* everything else of XNU's: traffic class, defunct, restrictions, wake from sleep ... */
}

/*
 * Returns 0 when the call was done (*res is its result), or -1 when the program's option has a counterpart that the caller should call with the mapped numbers
 * (*level, *name).  uap: s, level, name, val, valsize (set) / &valsize (get).
 */
int
nxnu_sockopt(struct thread *td, struct darwin_args *uap, bool set, int *res)
{
	int level = (int)uap->a[1], name = (int)uap->a[2], mapped = name, how = M_MAP;
	bool kev = false;

	if (nxnu_is_utun(td, (int)uap->a[0])) {		/* a tunnel (net_xnu_utun.c) */
		*res = nxnu_utun_sockopt(td, (int)uap->a[0], level, name, (void *)uap->a[3], (uint32_t)uap->a[4], (void *)uap->a[4], set);
		return (0);
	}
	if (nxnu_is_agent(td, (int)uap->a[0])) {		/* the network agent control socket */
		*res = nxnu_agent_sockopt(td, (int)uap->a[0], level, name, (void *)uap->a[3], (uint32_t)uap->a[4], (void *)uap->a[4], set);
		return (0);
	}
	if (level == SOL_SOCKET && nxnu_is_kev(td, (int)uap->a[0])) {	/* a kernel event socket: its buffer sizes and the like are accepted, read as 0 */
		kev = true;
		how = M_IGNORE;
		goto ignore;
	}
	if ((level == 0 && name == 25) || (level == IPPROTO_IPV6 && name == 125)) {	/* IP_BOUND_IF, IPV6_BOUND_IF: the interface's scope (net_xnu_scope.c) */
		u_int ix = 0;
		socklen_t len;

		if (set) {
			if ((socklen_t)uap->a[4] != sizeof(ix))
				*res = EINVAL;
			else if ((*res = copyin((void *)uap->a[3], &ix, sizeof(ix))) == 0)
				*res = nxnu_scope_bind(td, (int)uap->a[0], ix);
			return (0);
		}
		if ((*res = copyin((void *)uap->a[4], &len, sizeof(len))) == 0 && (*res = nxnu_scope_bound(td, (int)uap->a[0], &ix)) == 0) {
			len = MIN(len, sizeof(ix));
			if ((*res = copyout(&ix, (void *)uap->a[3], len)) == 0)
				*res = copyout(&len, (void *)uap->a[4], sizeof(len));
		}
		return (0);
	}
	if (level == SOL_SOCKET && (name == X_SO_DELEGATED || name == X_SO_DELEGATED_UUID)) {
		*res = set ? nxnu_delegate(td, uap, name) : ENOPROTOOPT;
		return (0);
	}
	if (level == SOL_SOCKET && nxnu_necpattr_sockopt(td, uap, set, res))	/* net_xnu_necpattr.c */
		return (0);
	switch (level) {
	case 0:			/* IPPROTO_IP */
		how = nxnu_ip_name(name, &mapped);
		break;
	case IPPROTO_IPV6:
		how = nxnu_ip6_name(name, &mapped);
		break;
	case IPPROTO_TCP:
		how = nxnu_tcp_name(name, &mapped);
		break;
	case SOL_SOCKET:
		if (name == X_SO_NREAD || name == X_SO_NWRITE) {	/* bytes waiting to be read / written: FIONREAD / TIOCOUTQ */
			int n = 0, error;
			socklen_t len;

			if (set) {
				*res = ENOPROTOOPT;
				return (0);
			}
			error = kern_ioctl(td, (int)uap->a[0], name == X_SO_NREAD ? FIONREAD : TIOCOUTQ, (caddr_t)&n);
			if (error == 0)
				error = copyin((void *)uap->a[4], &len, sizeof(len));
			if (error == 0 && len >= sizeof(n)) {
				error = copyout(&n, (void *)uap->a[3], sizeof(n));
				len = sizeof(n);
				if (error == 0)
					error = copyout(&len, (void *)uap->a[4], sizeof(len));
			}
			*res = error;
			return (0);
		}
		how = nxnu_sol_name(name, &mapped);
		break;
	default:
		return (-1);
	}
ignore:
	if (how == M_IGNORE) {
		int type;
		socklen_t tl = sizeof(type);

		/* an option that does nothing still needs a socket (EBADF, ENOTSOCK); the event socket is one to the program, not to FreeBSD */
		if (!kev && (*res = kern_getsockopt(td, (int)uap->a[0], SOL_SOCKET, SO_TYPE, &type, UIO_SYSSPACE, &tl)) != 0)
			return (0);
		if (!set) {			/* reads as 0 */
			int zero = 0;
			socklen_t len;

			if (copyin((void *)uap->a[4], &len, sizeof(len)) != 0 || len < sizeof(zero)) {
				*res = 0;
				return (0);
			}
			len = sizeof(zero);
			*res = copyout(&zero, (void *)uap->a[3], sizeof(zero));
			if (*res == 0)
				*res = copyout(&len, (void *)uap->a[4], sizeof(len));
			return (0);
		}
		*res = 0;
		return (0);
	}
	uap->a[2] = mapped;
	return (-1);
}
