/*
 * net_xnu_rtsock.c: the routing socket (PF_ROUTE, SOCK_RAW) of XNU on FreeBSD's.  The socket is FreeBSD's; its read and write are replaced so that a program of macOS talks the
 * messages of XNU on it (rt_msghdr of 92 bytes, sockaddrs padded to 4, AF_INET6 30) and the kernel talks its own: write() converts XNU's message to FreeBSD's (RTM_ADD,
 * RTM_DELETE, RTM_CHANGE, RTM_GET), read() converts what FreeBSD delivered (replies and the RTM_IFINFO / RTM_NEWADDR / RTM_DELADDR notifications) to XNU's.  route(8) and
 * configd's IPMonitor use it.  The layouts are in net_xnu.h; the conversions of the answers are those of the routing sysctl (net_xnu_route.c).
 * BSD-2-Clause, pearOS.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/capsicum.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/proc.h>
#include <sys/socket.h>
#include <sys/sysent.h>
#include <sys/syscallsubr.h>
#include <sys/uio.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>

#include "darwinator.h"
#include "net_xnu.h"

static MALLOC_DEFINE(M_NXNU_RT, "darwin_netxnurt", "darwinator XNU routing socket");

#define	RT_BUFMAX	8192
#define	NXNU_ROUNDUP(a)	((a) > 0 ? (1 + (((a) - 1) | (sizeof(uint32_t) - 1))) : sizeof(uint32_t))

static struct fileops nxnu_rtops;
static bool nxnu_rtops_init;

/* Darwin's route flags to FreeBSD's: the ones that XNU adds (cloning, global, scope ...) are dropped */
static int
nxnu_flags_in(int d)
{
	return (d & (RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_REJECT | RTF_DYNAMIC | RTF_MODIFIED | RTF_DONE | RTF_XRESOLVE | RTF_LLINFO | RTF_STATIC | RTF_BLACKHOLE |
	    RTF_PROTO2 | RTF_PROTO1 | RTF_BROADCAST | RTF_MULTICAST));
}

/* a message of XNU (len bytes) to FreeBSD's in out (outmax); *outlen is its length */
static int
nxnu_rt_msg_in(const char *in, size_t len, char *out, size_t outmax, size_t *outlen)
{
	const struct nxnu_rt_msghdr *d = (const struct nxnu_rt_msghdr *)in;
	struct rt_msghdr *b = (struct rt_msghdr *)out;
	size_t sp = sizeof(*d), dp = sizeof(*b);
	int i;

	if (len < sizeof(*d) || d->rtm_msglen > len || d->rtm_msglen < sizeof(*d))
		return (EINVAL);
	if (d->rtm_version != RTM_VERSION)
		return (EPROTONOSUPPORT);
	len = d->rtm_msglen;
	memset(out, 0, sizeof(*b));
	b->rtm_version = RTM_VERSION;
	b->rtm_type = d->rtm_type == NXNU_RTM_GET2 ? RTM_GET : d->rtm_type;
	b->rtm_index = d->rtm_index;
	b->rtm_flags = nxnu_flags_in(d->rtm_flags);
	b->rtm_addrs = d->rtm_addrs;
	b->rtm_pid = d->rtm_pid;
	b->rtm_seq = d->rtm_seq;
	b->rtm_errno = d->rtm_errno;
	b->rtm_inits = d->rtm_inits;
	b->rtm_rmx.rmx_locks = d->rtm_rmx.rmx_locks;
	b->rtm_rmx.rmx_mtu = d->rtm_rmx.rmx_mtu;
	b->rtm_rmx.rmx_hopcount = d->rtm_rmx.rmx_hopcount;
	b->rtm_rmx.rmx_expire = d->rtm_rmx.rmx_expire;
	b->rtm_rmx.rmx_recvpipe = d->rtm_rmx.rmx_recvpipe;
	b->rtm_rmx.rmx_sendpipe = d->rtm_rmx.rmx_sendpipe;
	b->rtm_rmx.rmx_ssthresh = d->rtm_rmx.rmx_ssthresh;
	b->rtm_rmx.rmx_rtt = d->rtm_rmx.rmx_rtt;
	b->rtm_rmx.rmx_rttvar = d->rtm_rmx.rmx_rttvar;
	b->rtm_rmx.rmx_pksent = d->rtm_rmx.rmx_pksent;
	for (i = 0; i < NXNU_RTAX_MAX; i++) {
		const struct sockaddr *sa;
		size_t slen, n;
		struct sockaddr_storage ss;

		if ((d->rtm_addrs & (1 << i)) == 0)
			continue;
		if (sp + 1 > len)
			return (EINVAL);
		sa = (const struct sockaddr *)(in + sp);
		slen = sa->sa_len;
		n = slen ? NXNU_ROUNDUP(slen) : sizeof(uint32_t);
		if (sp + n > len)
			return (EINVAL);
		memset(&ss, 0, sizeof(ss));
		if (slen == 0) {
			/* a zero-length address: the default route's mask (all zero) in the family of the destination */
			slen = 0;
		} else {
			if (slen > sizeof(ss))
				return (EINVAL);
			memcpy(&ss, sa, slen);
		}
		if (ss.ss_family == NXNU_AF_INET6) {
			struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;

			ss.ss_family = AF_INET6;
			s6->sin6_len = sizeof(*s6);
			if (IN6_IS_ADDR_LINKLOCAL(&s6->sin6_addr) || IN6_IS_ADDR_MC_LINKLOCAL(&s6->sin6_addr)) {	/* the scope is in the address on XNU */
				if (s6->sin6_scope_id == 0)
					s6->sin6_scope_id = (s6->sin6_addr.s6_addr[2] << 8) | s6->sin6_addr.s6_addr[3];
				s6->sin6_addr.s6_addr[2] = s6->sin6_addr.s6_addr[3] = 0;
			}
		} else if (ss.ss_family == AF_INET && (i == NXNU_RTAX_NETMASK || i == NXNU_RTAX_GENMASK)) {
			ss.ss_len = sizeof(struct sockaddr_in);		/* XNU cuts a mask after its last non-zero byte */
		} else if (slen == 0) {
			ss.ss_len = sizeof(struct sockaddr_in);
			ss.ss_family = AF_INET;
		}
		slen = ss.ss_len ? ss.ss_len : slen;
		n = roundup(slen, sizeof(long));
		if (dp + n > outmax)
			return (EMSGSIZE);
		memset(out + dp, 0, n);
		memcpy(out + dp, &ss, slen);
		dp += n;
		sp += NXNU_ROUNDUP(sa->sa_len);
	}
	b->rtm_msglen = dp;
	*outlen = dp;
	return (0);
}

static int
nxnu_rt_write(struct file *fp, struct uio *uio, struct ucred *cred, int flags, struct thread *td)
{
	char *in, *out;
	size_t len = uio->uio_resid, olen = 0;
	struct iovec iov;
	struct uio kuio;
	int error;

	if (len > RT_BUFMAX || len < sizeof(struct nxnu_rt_msghdr))
		return (EMSGSIZE);
	in = malloc(len, M_NXNU_RT, M_WAITOK);
	out = malloc(RT_BUFMAX, M_NXNU_RT, M_WAITOK);
	if ((error = uiomove(in, len, uio)) == 0 && (error = nxnu_rt_msg_in(in, len, out, RT_BUFMAX, &olen)) == 0 &&
	    (((const struct nxnu_rt_msghdr *)in)->rtm_flags & NXNU_RTF_IFSCOPE) != 0 && ((const struct nxnu_rt_msghdr *)in)->rtm_index != 0) {
		error = nxnu_scope_rt_write(fp->f_data, out, olen, td);		/* a scoped route: its own table (net_xnu_scope.c) */
	} else if (error == 0) {
		iov.iov_base = out;
		iov.iov_len = olen;
		kuio.uio_iov = &iov;
		kuio.uio_iovcnt = 1;
		kuio.uio_offset = 0;
		kuio.uio_resid = olen;
		kuio.uio_segflg = UIO_SYSSPACE;
		kuio.uio_rw = UIO_WRITE;
		kuio.uio_td = td;
		error = socketops.fo_write(fp, &kuio, cred, flags, td);
	}
	free(in, M_NXNU_RT);
	free(out, M_NXNU_RT);
	return (error);
}

static int
nxnu_rt_read(struct file *fp, struct uio *uio, struct ucred *cred, int flags, struct thread *td)
{
	char *in, *out;
	struct iovec iov;
	struct uio kuio;
	struct nxnu_buf ob;
	int error;

	in = malloc(RT_BUFMAX, M_NXNU_RT, M_WAITOK);
	out = malloc(RT_BUFMAX * 2, M_NXNU_RT, M_WAITOK);
	for (;;) {
		const struct rt_msghdr *rtm = (const struct rt_msghdr *)in;
		size_t n;

		iov.iov_base = in;
		iov.iov_len = RT_BUFMAX;
		kuio.uio_iov = &iov;
		kuio.uio_iovcnt = 1;
		kuio.uio_offset = 0;
		kuio.uio_resid = RT_BUFMAX;
		kuio.uio_segflg = UIO_SYSSPACE;
		kuio.uio_rw = UIO_READ;
		kuio.uio_td = td;
		error = socketops.fo_read(fp, &kuio, cred, flags, td);
		if (error != 0)
			break;
		n = RT_BUFMAX - kuio.uio_resid;
		if (n < sizeof(*rtm) || rtm->rtm_msglen > n)
			continue;
		ob.p = out;
		ob.len = 0;
		ob.cap = RT_BUFMAX * 2;
		switch (rtm->rtm_type) {
		case RTM_IFINFO:
		case RTM_NEWADDR:
		case RTM_DELADDR:
			error = nxnu_conv_iflist(in, rtm->rtm_msglen, NULL, 0, false, &ob);
			break;
		case RTM_ADD: case RTM_DELETE: case RTM_CHANGE: case RTM_GET: case RTM_LOSING: case RTM_REDIRECT:
		case RTM_MISS: case RTM_LOCK: case RTM_RESOLVE:
			error = nxnu_conv_dump(td, in, rtm->rtm_msglen, false, 1, &ob);
			break;
		default:
			continue;		/* RTM_IFANNOUNCE, RTM_IEEE80211, multicast: XNU tells them by kernel events */
		}
		if (error != 0 || ob.len == 0)
			continue;
		error = uiomove(out, MIN(ob.len, (size_t)uio->uio_resid), uio);
		break;
	}
	free(in, M_NXNU_RT);
	free(out, M_NXNU_RT);
	return (error);
}

static int
nxnu_rt_close(struct file *fp, struct thread *td)
{
	nxnu_scope_unlisten(fp->f_data);
	return (socketops.fo_close(fp, td));
}

/* the descriptor fd was made by socket(PF_ROUTE, ...): give it the read and write of XNU's messages */
void
nxnu_rt_attach(struct thread *td, int fd)
{
	struct file *fp;
	cap_rights_t rights;

	if (!nxnu_rtops_init) {
		nxnu_rtops = socketops;
		nxnu_rtops.fo_read = nxnu_rt_read;
		nxnu_rtops.fo_write = nxnu_rt_write;
		nxnu_rtops.fo_close = nxnu_rt_close;
		nxnu_rtops_init = true;
	}
	if (fget(td, fd, cap_rights_init_one(&rights, CAP_READ), &fp) != 0)
		return;
	if (fp->f_type == DTYPE_SOCKET) {
		nxnu_scope_listen(fp->f_data);
		fp->f_ops = &nxnu_rtops;
	}
	fdrop(fp, td);
}
